import csv
from datetime import datetime, timedelta
import hashlib
import json
import logging
import os
from django.db import models
from django.urls import reverse
from django.db import transaction
from django.core.files.base import ContentFile
from django.contrib import messages
from django.shortcuts import get_object_or_404
from django.http import HttpResponseForbidden, JsonResponse
from django.shortcuts import redirect, render
from django.contrib.auth.decorators import login_required
from django.views.decorators.cache import never_cache
import uuid
from django.http import JsonResponse, HttpResponse, FileResponse
from django.views.decorators.http import require_http_methods
from django.conf import settings
from django.db.models import Q, Count
from django.utils import timezone
from django.core.paginator import Paginator
from django.http import HttpResponse
from Cryptodome.Cipher import AES
from cryptography.fernet import Fernet
from django.contrib.auth.models import Group
from django.shortcuts import get_object_or_404

from .geoip_utils import get_ip_info
from .notification_utils import send_document_notification
from .crypto_utils import encrypt_file_content
from .permissions import user_can_access_document
from authentification.views import get_client_ip
from .models import ActivityLog, Document, DocumentAccessPolicy, DocumentCryptoMeta, DocumentVersion, Notification
from authentification.models import AllowedIPRange, RemoteAccessRequest, UserDepartment, Department, User, LoginAttempt

# Create your views here.

logger = logging.getLogger(__name__)

# CHiffrement et déchifrement AES-256-GCM pour les fichiers uploadés et téléchargés

def access_via_token(request, token):
    # Récupère la politique active via le token
    policy = get_object_or_404(
        DocumentAccessPolicy, 
        share_token=token, 
        is_active=True,
        can_view=True
    )
    
    # Vérifie l'expiration
    if policy.is_expired():
        return HttpResponseForbidden("Ce lien a expiré.")
    
    document = policy.document

# ════════════════════════════════════════════════════════
# VUE 1 — DASHBOARD (protégé)
# ════════════════════════════════════════════════════════

@login_required
@never_cache
def dashboard_view(request):
    """
    Dashboard principal de l'utilisateur connecté.

    Données exposées :
      - 10 dernières activités de l'utilisateur
      - 5 dernières tentatives de connexion sur son email
    """
    user = request.user

    recent_logs = ActivityLog.objects.filter(
        user=user
    ).select_related('document').order_by('-created_at')[:10]

    recent_attempts = LoginAttempt.objects.filter(
        email=user.email
    ).order_by('-created_at')[:5]

    return render(request, 'dashboard.html', {
        'user':             user,
        'recent_logs':      recent_logs,
        'recent_attempts':  recent_attempts,
    })

# ════════════════════════════════════════════════════════
# VUE 2 — UPLOAD DOCUMENT (protégé)
# ════════════════════════════════════════════════════════
# views.py - Remplacez la fonction upload_document par celle-ci

@login_required
@require_http_methods(["POST"])
def upload_document(request):
    """Upload d'un document avec chiffrement AES-256 réel"""
    try:
        file = request.FILES.get('file')
        if not file:
            return JsonResponse({'error': 'Aucun fichier fourni'}, status=400)
        
        
        # ✅ Validation du type de fichier
        allowed_types = ['.pdf', '.docx', '.zip', '.xlsx', '.png', '.jpg', '.jpeg', '.txt', '.md', '.pptx']
        file_ext = os.path.splitext(file.name)[1].lower()
        if file_ext not in allowed_types:
            return JsonResponse({'error': f'Type de fichier non supporté: {file_ext}'}, status=400)
        
        # Validation de la taille (100 MB max)
        if file.size > 100 * 1024 * 1024:
            return JsonResponse({'error': 'Fichier trop volumineux (max 100 MB)'}, status=400)
        
        # 1. Lire le contenu en mémoire
        file_content = file.read()
        
        # 2. Chiffrer le contenu
        crypto_data = encrypt_file_content(file_content)
        
        # 3. Créer le document avec le fichier CHIFFRÉ
        encrypted_file = ContentFile(crypto_data['encrypted_blob'], name=file.name)
        
        document = Document.objects.create(
            owner=request.user,
            title=request.POST.get('title', file.name),
            description=request.POST.get('description', ''),
            file=encrypted_file,  # ← Stocke le blob chiffré !
            file_size=file.size,   # Taille originale pour les stats
            file_type=file.content_type,
            file_hash=crypto_data['file_hash'],  # ← Le nouveau champ
            category=request.POST.get('category', 'other'),
            status=Document.Status.ENCRYPTED
        )
        
        # 4. Créer les métadonnées de chiffrement (obligatoire)
        DocumentCryptoMeta.objects.create(
            document=document,
            wrapped_dek=crypto_data['wrapped_dek'],
            iv=crypto_data['iv'],
            auth_tag=crypto_data['tag'],
            master_key_id=settings.MASTER_KEY_ID  # Ajoutez 'v1' dans settings
        )
        
        # ✅ Journalisation
        ActivityLog.objects.create(
            user=request.user,
            action=ActivityLog.Action.UPLOAD,
            description=f"Upload du document: {title}",
            document=document,
            ip_address=get_client_ip(request)
        )
        
        return JsonResponse({
            'success': True,
            'message': 'Fichier uploadé avec succès',
            'document': {
                'id': str(document.id),
                'slug': document.slug,
                'name': document.title,
                'size': document.file_size_human,
                'upload_date': document.created_at.strftime('%Y-%m-%d %H:%M'),
                'status': document.status
            }
        }, status=200)
        
    except Exception as e:
        import traceback
        traceback.print_exc()
        return JsonResponse({'error': str(e)}, status=500)
    
# ════════════════════════════════════════════════════════
# VUE 3 — FILES (Mes documents)
# ════════════════════════════════════════════════════════

@login_required
@never_cache
def files_view(request):
    """Page d'affichage des fichiers de l'utilisateur avec filtrage via DocumentAccessPolicy"""
    user = request.user
    
    # Récupérer les départements de l'utilisateur
    user_departments = UserDepartment.objects.filter(user=user).values_list('department_id', flat=True)
    
    # Construction de la requête de filtrage (ZERO TRUST)
    # L'utilisateur a accès aux documents si :
    # 1. Il en est le propriétaire
    # 2. Il existe une politique active avec :
    #    - is_global = True
    #    - target_user = user
    #    - target_department dans ses départements
    query = Q(owner=user)
    
    # Politiques globales
    query |= Q(access_policies__is_global=True, access_policies__is_active=True)
    
    # Politiques ciblant l'utilisateur directement
    query |= Q(access_policies__target_user=user, access_policies__is_active=True)
    
    # Politiques ciblant un département de l'utilisateur
    if user_departments:
        query |= Q(
            access_policies__target_department__in=user_departments,
            access_policies__is_active=True
        )
    
    # Filtrer les documents distincts (une politique peut donner plusieurs fois le même document)
    all_documents = Document.objects.filter(query).distinct().order_by('-created_at')
    
    # Récupérer les tentatives de connexion et logs
    recent_attempts = LoginAttempt.objects.filter(
        email=user.email
    ).order_by('-created_at')[:5]
    
    recent_logs = ActivityLog.objects.filter(
        user=user
    ).order_by('-created_at')[:10]
    
    # Calculer le stockage total utilisé (uniquement les documents possédés)
    owned_documents = Document.objects.filter(owner=user)
    total_storage = sum(doc.file_size for doc in owned_documents) / (1024 * 1024 * 1024)
    
    context = {
        'user': user,
        'documents': all_documents,
        'recent_attempts': recent_attempts,
        'recent_logs': recent_logs,
        'total_files': all_documents.count(),
        'total_storage': round(total_storage, 1),
        'owned_count': owned_documents.count(),
        'shared_count': all_documents.count() - owned_documents.count(),
    }
    return render(request, 'files.html', context)


# ═══════════════════════════════════════════════════════════════════
# VUE 4 — TÉLÉCHARGEMENT AVEC SLUG
# ═══════════════════════════════════════════════════════════════════

@login_required
def download_document(request, slug):
    """
    Téléchargement d'un document avec déchiffrement AES-256-GCM.
    Reprend exactement la logique de preview_document.
    """
    document = get_object_or_404(Document, slug=slug)
    user = request.user

    if not user_can_access_document(user, document):
        messages.error(request, "Accès refusé.")
        return redirect('files')

    try:
        crypto_meta = document.crypto_meta
    except DocumentCryptoMeta.DoesNotExist:
        # non chiffré
        response = FileResponse(document.file.open(), content_type=document.file_type or 'application/octet-stream')
        response['Content-Disposition'] = f'attachment; filename="{document.title}"'
        ActivityLog.objects.create(
            user=user,
            action=ActivityLog.Action.DOWNLOAD,
            description=f"Téléchargement non chiffré: {document.title}",
            document=document,
            ip_address=get_client_ip(request)
        )
        return response

    try:
        encrypted_blob = document.file.read()
        logger.info(f"download_document: blob size={len(encrypted_blob)}")

        # Récupération des clés
        fernet = Fernet(settings.MASTER_KEY.encode())
        wrapped_dek = crypto_meta.wrapped_dek
        iv = bytes.fromhex(crypto_meta.iv)
        tag = bytes.fromhex(crypto_meta.auth_tag)

        dek = fernet.decrypt(wrapped_dek.encode())
        # Extraction du ciphertext : on suppose que le blob = IV + ciphertext + tag (12+16)
        ciphertext = encrypted_blob[12:-16]
        logger.info(f"ciphertext size={len(ciphertext)}")

        cipher = AES.new(dek, AES.MODE_GCM, nonce=iv)
        decrypted_data = cipher.decrypt_and_verify(ciphertext, tag)
        logger.info(f"decrypted size={len(decrypted_data)}")

        # Vérification hash
        if document.file_hash:
            computed_hash = hashlib.sha256(decrypted_data).hexdigest()
            if computed_hash != document.file_hash:
                raise ValueError("Hash mismatch")

    except Exception as e:
        logger.exception("Erreur déchiffrement download")
        messages.error(request, f"Erreur de déchiffrement : {e}")
        ActivityLog.objects.create(
            user=user,
            action=ActivityLog.Action.DOWNLOAD,
            description=f"Échec déchiffrement: {document.title}",
            document=document,
            ip_address=get_client_ip(request)
        )
        return redirect('files')

    ActivityLog.objects.create(
        user=user,
        action=ActivityLog.Action.DOWNLOAD,
        description=f"Téléchargement réussi: {document.title}",
        document=document,
        ip_address=get_client_ip(request)
    )

    response = HttpResponse(decrypted_data, content_type=document.file_type or 'application/octet-stream')
    response['Content-Disposition'] = f'attachment; filename="{document.title}"'
    return response


# ═══════════════════════════════════════════════════════════════════
# VUE 5 — SUPPRESSION AVEC SLUG
# ═══════════════════════════════════════════════════════════════════

@login_required
@require_http_methods(["DELETE"])
def delete_document(request, slug):
    try:
        document = get_object_or_404(Document, slug=slug, owner=request.user)
        doc_name = document.title
        document.file.delete()
        document.delete()
        
        ActivityLog.objects.create(
            user=request.user,
            action=ActivityLog.Action.DELETE,
            description=f"Suppression du document: {doc_name}",
            ip_address=get_client_ip(request)
        )
        
        return JsonResponse({'success': True, 'message': 'Document supprimé avec succès'})
        
    except Document.DoesNotExist:
        return JsonResponse({'error': 'Document non trouvé'}, status=404)


# ═══════════════════════════════════════════════════════════════════
# VUE 6 — PARTAGE AVEC SLUG
# ═══════════════════════════════════════════════════════════════════

@login_required
@require_http_methods(["POST"])
def share_document(request, slug):
    """
    Partage un document via DocumentAccessPolicy.
    - Si email fourni : partage direct avec un utilisateur (notification envoyée)
    - Sinon : création d'un lien public avec token
    """
    try:
        document = get_object_or_404(Document, slug=slug, owner=request.user)
        
        # Récupérer les paramètres du formulaire
        email = request.POST.get('email')
        permission = request.POST.get('permission', 'view')  # view, download, edit
        days_valid = int(request.POST.get('days_valid', 7))
        
        # Déterminer les droits accordés
        can_view = True  # toujours accordé
        can_download = permission in ['download', 'edit']
        can_edit = permission == 'edit'
        
        # Créer la politique d'accès
        policy = DocumentAccessPolicy.objects.create(
            document=document,
            created_by=request.user,
            is_active=True,
            expires_at=timezone.now() + timedelta(days=days_valid),
            can_view=can_view,
            can_download=can_download,
            can_edit=can_edit,
            # Les champs target_user, share_token seront remplis plus tard
        )
        
        share_url = None
        token = None
        
        if email:
            # Partage avec un utilisateur spécifique
            try:
                shared_user = User.objects.get(email=email)
                policy.target_user = shared_user
                policy.save()
                
                # Notification
                Notification.objects.create(
                    user=shared_user,
                    title="Nouveau document partagé",
                    message=f"{request.user.full_name} a partagé '{document.title}' avec vous.",
                    type=Notification.Type.INFO
                )
            except User.DoesNotExist:
                # Si l'utilisateur n'existe pas, on supprime la politique créée et on renvoie une erreur
                policy.delete()
                return JsonResponse({'error': 'Utilisateur non trouvé'}, status=404)
        else:
            # Partage par lien public : génération d'un token
            policy.share_token = uuid.uuid4()
            policy.save()
            token = str(policy.share_token)
            share_url = f"{request.build_absolute_uri('/')}share/{token}/"
        
        # Marquer le document comme partagé (utile pour l'interface)
        document.is_shared = True
        document.save()
        
        # Journalisation
        ActivityLog.objects.create(
            user=request.user,
            action=ActivityLog.Action.SHARE,
            description=f"Partage du document '{document.title}' avec {email or 'lien public'}",
            document=document,
            ip_address=get_client_ip(request)
        )
        
        return JsonResponse({
            'success': True,
            'message': 'Document partagé avec succès',
            'share_url': share_url,
            'token': token,
            'policy_id': str(policy.id)  # optionnel pour référence
        })
        
    except Document.DoesNotExist:
        return JsonResponse({'error': 'Document non trouvé'}, status=404)
    except Exception as e:
        # Gestion des erreurs imprévues
        return JsonResponse({'error': str(e)}, status=500)


# ═══════════════════════════════════════════════════════════════════
# VUE 7 — LISTE DES DOCUMENTS (AJAX) - retourne les slugs aussi
# ═══════════════════════════════════════════════════════════════════

@login_required
def list_documents_api(request):
    documents = Document.objects.filter(owner=request.user).order_by('-created_at')
    
    # Filtres
    doc_type = request.GET.get('type')
    status_filter = request.GET.get('status')
    search = request.GET.get('search')
    
    if doc_type and doc_type != 'all':
        documents = documents.filter(file_type__icontains=doc_type)
    if status_filter and status_filter != 'all':
        documents = documents.filter(status=status_filter)
    if search:
        documents = documents.filter(Q(title__icontains=search))
    
    # Pagination
    page = int(request.GET.get('page', 1))
    per_page = int(request.GET.get('per_page', 10))
    
    paginator = Paginator(documents, per_page)
    page_obj = paginator.get_page(page)
    
    data = {
        'documents': [
            {
                'id': str(doc.id),
                'slug': doc.slug,  # ← Ajout du slug ici
                'name': doc.title,
                'description': doc.description or '',
                'status': doc.status,
                'status_label': doc.get_status_display(),
                'size': doc.file_size_human,
                'size_bytes': doc.file_size,
                'upload_date': doc.created_at.strftime('%Y-%m-%d'),
                'type': doc.file_type.split('/')[-1] if doc.file_type else 'unknown',
            }
            for doc in page_obj
        ],
        'total': paginator.count,
        'page': page,
        'total_pages': paginator.num_pages,
    }
    
    return JsonResponse(data)

 
# ═══════════════════════════════════════════════════════════════════
# VUE 8 — ACCÈS AU DOCUMENT PARTAGÉ (sans authentification)
# ═══════════════════════════════════════════════════════════════════

@never_cache
def shared_document_view(request, token):
    """
    Accès à un document partagé via lien public (token).
    Utilise DocumentAccessPolicy avec share_token.
    """
    if not token:
        return render(request, 'share_expired.html', {'message': 'Lien de partage invalide.'})

    try:
        # Récupérer la politique active avec ce token
        policy = DocumentAccessPolicy.objects.get(
            share_token=token,
            is_active=True,
            can_view=True  # Assure que la politique autorise la visualisation
        )
    except DocumentAccessPolicy.DoesNotExist:
        return render(request, 'share_expired.html', {'message': 'Lien de partage invalide.'})

    # Vérifier l'expiration
    if policy.is_expired():
        policy.is_active = False
        policy.save()
        return render(request, 'share_expired.html', {'message': 'Ce lien a expiré.'})

    document = policy.document

    # Construire le contexte pour la template
    context = {
        'document': document,
        'share': {
            'shared_by': policy.created_by,          # L'émetteur
            'permission': 'edit' if policy.can_edit else ('download' if policy.can_download else 'view'),
            'expires_at': policy.expires_at,
            'is_active': policy.is_active,
            # On garde une compatibilité avec l'ancien template en ajoutant les attributs nécessaires
        },
        'shared_by': policy.created_by,              # Pour un accès direct
        'can_download': policy.can_download,         # booléen
        'can_view': True,                            # toujours vrai ici
        'can_edit': policy.can_edit,                 # si besoin
    }

    return render(request, 'shared_document.html', context)


# ═══════════════════════════════════════════════════════════════════
# VUE 9 — TÉLÉCHARGEMENT DEPUIS LIEN PARTAGÉ
# ═══════════════════════════════════════════════════════════════════

@never_cache
def download_shared_file(request, token):
    """
    Téléchargement d'un document depuis un lien partagé (token).
    Utilise DocumentAccessPolicy et déchiffre le fichier avec vérification.
    """
    try:
        policy = DocumentAccessPolicy.objects.get(
            share_token=token,
            is_active=True,
            can_view=True
        )
    except DocumentAccessPolicy.DoesNotExist:
        return JsonResponse({'error': 'Lien de partage invalide.'}, status=404)

    # Vérifier l'expiration
    if policy.is_expired():
        policy.is_active = False
        policy.save()
        return JsonResponse({'error': 'Ce lien a expiré.'}, status=403)

    # Vérifier la permission de téléchargement
    if not (policy.can_download or policy.can_edit):
        return JsonResponse({'error': 'Permission non accordée pour le téléchargement.'}, status=403)

    document = policy.document

    # Tentative de déchiffrement (si DocumentCryptoMeta existe)
    try:
        crypto_meta = document.crypto_meta
    except DocumentCryptoMeta.DoesNotExist:
        # Si le document n'est pas chiffré, on le sert en clair (fallback)
        response = FileResponse(document.file.open(), content_type=document.file_type or 'application/octet-stream')
        response['Content-Disposition'] = f'attachment; filename="{document.title}"'
        return response

    # Lire le fichier chiffré
    try:
        encrypted_blob = document.file.read()
    except Exception:
        return JsonResponse({'error': 'Erreur de lecture du fichier.'}, status=500)

    # Déchiffrer avec vérification du tag
    try:
        fernet = Fernet(settings.MASTER_KEY.encode())
        wrapped_dek = crypto_meta.wrapped_dek
        iv = bytes.fromhex(crypto_meta.iv)
        tag = bytes.fromhex(crypto_meta.auth_tag)

        dek = fernet.decrypt(wrapped_dek.encode())

        # Le blob stocké contient IV + Ciphertext + Tag (12 + longueur + 16)
        # Si vous stockez uniquement le ciphertext pur, ajustez cette extraction
        ciphertext = encrypted_blob[12:-16]

        cipher = AES.new(dek, AES.MODE_GCM, nonce=iv)
        decrypted_data = cipher.decrypt_and_verify(ciphertext, tag)

    except ValueError:
        # Tag invalide = fichier corrompu ou modifié
        return JsonResponse({'error': 'Le fichier est corrompu ou a été altéré.'}, status=403)
    except Exception:
        return JsonResponse({'error': 'Erreur de déchiffrement.'}, status=500)

    # Vérification facultative du hash (intégrité du contenu original)
    if document.file_hash:
        computed_hash = hashlib.sha256(decrypted_data).hexdigest()
        if computed_hash != document.file_hash:
            return JsonResponse({'error': 'L’intégrité du fichier est compromise.'}, status=403)

    # Retourner le fichier déchiffré
    response = HttpResponse(decrypted_data, content_type=document.file_type or 'application/octet-stream')
    response['Content-Disposition'] = f'attachment; filename="{document.title}"'
    response['X-Decrypted'] = 'AES-256-GCM'
    return response


# ═══════════════════════════════════════════════════════════════════
# VUE 10 — STATISTIQUES POUR LE DASHBOARD
# ═══════════════════════════════════════════════════════════════════

@login_required
def dashboard_stats(request):
    """
    API retournant les statistiques pour le dashboard.
    """
    user = request.user

    # Statistiques des documents possédés par l'utilisateur
    owned_documents = Document.objects.filter(owner=user)
    total_files = owned_documents.count()
    total_size = sum(doc.file_size for doc in owned_documents)
    total_size_gb = total_size / (1024 * 1024 * 1024)

    # Statistiques de partage avec DocumentAccessPolicy
    # Partages envoyés (politiques créées par l'utilisateur, actives)
    shares_sent = DocumentAccessPolicy.objects.filter(
        created_by=user,
        is_active=True
    ).count()

    # Partages reçus (politiques ciblant directement l'utilisateur, actives)
    shares_received = DocumentAccessPolicy.objects.filter(
        target_user=user,
        is_active=True
    ).count()

    # Dernier document uploadé par l'utilisateur
    last_upload = owned_documents.order_by('-created_at').first()

    # Activité récente (24h) de l'utilisateur
    recent_activity = ActivityLog.objects.filter(
        user=user,
        created_at__gte=timezone.now() - timedelta(hours=24)
    ).count()

    return JsonResponse({
        'total_files': total_files,
        'total_storage_gb': round(total_size_gb, 2),
        'total_storage_percent': round((total_size_gb / 50) * 100, 1) if total_size_gb < 50 else 100,
        'recent_actions': recent_activity,
        'last_upload': last_upload.title if last_upload else None,
        'last_upload_date': last_upload.created_at.strftime('%Y-%m-%d %H:%M') if last_upload else None,
        'shares_sent': shares_sent,
        'shares_received': shares_received,
    })


@login_required
def create_document_view(request):
    """Création d'un document avec chiffrement et choix multiples de diffusion (via DocumentAccessPolicy)"""
    
    if request.method == 'POST':
        title = request.POST.get('title')
        description = request.POST.get('description')
        file = request.FILES.get('file')
        category = request.POST.get('category', 'other')
        
        permission_types = request.POST.getlist('permission_types')  # ['global', 'department', 'specific']
        
        # ── Validations ─────────────────────────────────────────────
        if not title or not file:
            messages.error(request, "Le titre et le fichier sont obligatoires.")
            return redirect('create_document')
        
        if not permission_types:
            messages.error(request, "Veuillez sélectionner au moins un type de diffusion.")
            return redirect('create_document')
        
        if file.size > 100 * 1024 * 1024:
            messages.error(request, "Fichier trop volumineux (max 100 MB)")
            return redirect('create_document')
        
        allowed_extensions = ['.pdf', '.docx', '.zip', '.xlsx', '.png', '.jpg', '.jpeg', '.txt', '.md', '.pptx']
        file_ext = os.path.splitext(file.name)[1].lower()
        if file_ext not in allowed_extensions:
            messages.error(request, f"Type de fichier non supporté: {file_ext}")
            return redirect('create_document')
        
        # ── Lire et chiffrer le contenu ─────────────────────────────
        try:
            file_content = file.read()
            crypto_data = encrypt_file_content(file_content)  # retourne dict avec encrypted_blob, file_hash, wrapped_dek, iv, tag
        except Exception as e:
            messages.error(request, f"Erreur lors du chiffrement : {str(e)}")
            return redirect('create_document')
        
        # ── Création du document avec le fichier chiffré ────────────
        encrypted_file = ContentFile(crypto_data['encrypted_blob'], name=file.name)
        
        document = Document.objects.create(
            owner=request.user,
            title=title,
            description=description,
            file=encrypted_file,               # ← stockage du blob chiffré
            file_size=file.size,               # taille originale (pour statistiques)
            file_type=file.content_type,
            file_hash=crypto_data['file_hash'],
            category=category,
            status=Document.Status.ENCRYPTED
        )
        
        # ── Création des métadonnées de chiffrement ──────────────────
        DocumentCryptoMeta.objects.create(
            document=document,
            wrapped_dek=crypto_data['wrapped_dek'],
            iv=crypto_data['iv'],
            auth_tag=crypto_data['tag'],
            master_key_id=settings.MASTER_KEY_ID,  # ex: 'v1' (à définir dans settings)
            algorithm='AES-256-GCM'
        )
        
        # ── Création des politiques d'accès (DocumentAccessPolicy) ──
        # Pour chaque type de diffusion sélectionné, on crée une ou plusieurs politiques
        recipients = set()  # pour stocker tous les destinataires uniques
        policies_created = []
        
        # 1) Diffusion GLOBALE
        if 'global' in permission_types:
            policy = DocumentAccessPolicy.objects.create(
                document=document,
                created_by=request.user,
                is_global=True,
                can_view=True,
                can_download=True,
                can_edit=False,
                is_active=True,
                expires_at=None  # pas d'expiration
            )
            policies_created.append('global')
            # Tous les utilisateurs sauf l'émetteur
            all_users = User.objects.exclude(id=request.user.id)
            recipients.update(all_users)
        
        # 2) Diffusion par DÉPARTEMENT
        if 'department' in permission_types:
            department_ids = request.POST.getlist('departments')
            if department_ids:
                departments = Department.objects.filter(id__in=department_ids)
                for dept in departments:
                    policy = DocumentAccessPolicy.objects.create(
                        document=document,
                        created_by=request.user,
                        is_global=False,
                        target_department=dept,
                        can_view=True,
                        can_download=True,
                        can_edit=False,
                        is_active=True,
                        expires_at=None
                    )
                policies_created.append(f'départements ({departments.count()})')
                # Utilisateurs des départements (sauf l'émetteur)
                dept_users = User.objects.filter(
                    departments__department__in=departments
                ).exclude(id=request.user.id)
                recipients.update(dept_users)
            else:
                messages.warning(request, "Vous avez sélectionné 'Département' mais aucun département choisi. Aucune politique créée pour ce type.")
        
        # 3) Diffusion SPÉCIFIQUE (utilisateurs)
        if 'specific' in permission_types:
            user_ids = request.POST.getlist('users')
            if user_ids:
                users = User.objects.filter(id__in=user_ids)
                for user_target in users:
                    policy = DocumentAccessPolicy.objects.create(
                        document=document,
                        created_by=request.user,
                        is_global=False,
                        target_user=user_target,
                        can_view=True,
                        can_download=True,
                        can_edit=False,
                        is_active=True,
                        expires_at=None
                    )
                policies_created.append(f'utilisateurs ({users.count()})')
                # On ajoute directement les utilisateurs sélectionnés (sauf l'émetteur)
                recipients.update(users.exclude(id=request.user.id))
            else:
                messages.warning(request, "Vous avez sélectionné 'Spécifique' mais aucun utilisateur choisi. Aucune politique créée pour ce type.")

        # ── Envoyer les notifications ──────────────────────────────
        if recipients:
            send_document_notification(document, recipients, request.user, action='créé')
        
        # ── Journalisation ──────────────────────────────────────────
        ActivityLog.objects.create(
            user=request.user,
            action=ActivityLog.Action.UPLOAD,
            description=f"Document '{title}' créé avec diffusion: {', '.join(policies_created)}",
            document=document,
            ip_address=get_client_ip(request)
        )
        
        messages.success(request, f"Document '{title}' créé avec succès ! (chiffré avec AES-256-GCM)")
        return redirect('files')
    
    # ── GET : afficher le formulaire ────────────────────────────────
    users = User.objects.exclude(id=request.user.id)
    departments = Department.objects.all()
    
    # On garde la liste des types de diffusion possibles (pour l'affichage)
    PERMISSION_TYPE_CHOICES = [
        ('global', 'Global (toute la structure)'),
        ('department', 'Département (service)'),
        ('specific', 'Spécifique (personnes)'),
    ]
    
    return render(request, 'create_doc.html', {
        'users': users,
        'departments': departments,
        'permission_type_choices': PERMISSION_TYPE_CHOICES,
    })


@login_required
def update_document_permissions(request, slug):
    """Mettre à jour les permissions d'un document existant (via DocumentAccessPolicy)"""
    document = get_object_or_404(Document, slug=slug, owner=request.user)
    
    if request.method == 'POST':
        # Récupérer le type de diffusion sélectionné (un seul type)
        permission_type = request.POST.get('permission_type', 'global')  # 'global', 'department', 'specific'
        
        # Supprimer toutes les anciennes politiques pour ce document (seul le propriétaire peut le faire)
        with transaction.atomic():
            document.access_policies.all().delete()
            
            # Créer les nouvelles politiques selon le type
            if permission_type == 'global':
                # Une seule politique globale
                DocumentAccessPolicy.objects.create(
                    document=document,
                    created_by=request.user,
                    is_global=True,
                    can_view=True,
                    can_download=True,
                    can_edit=False,   # À ajuster selon vos besoins
                    is_active=True,
                    expires_at=None
                )
                description = "Global (toute la structure)"
                
            elif permission_type == 'department':
                departments_ids = request.POST.getlist('departments')
                if departments_ids:
                    departments = Department.objects.filter(id__in=departments_ids)
                    for dept in departments:
                        DocumentAccessPolicy.objects.create(
                            document=document,
                            created_by=request.user,
                            is_global=False,
                            target_department=dept,
                            can_view=True,
                            can_download=True,
                            can_edit=False,
                            is_active=True,
                            expires_at=None
                        )
                    description = f"Départements ({', '.join(dept.name for dept in departments)})"
                else:
                    messages.warning(request, "Aucun département sélectionné, aucune politique créée.")
                    return redirect('view_document', slug=document.slug)
                
            elif permission_type == 'specific':
                users_ids = request.POST.getlist('users')
                if users_ids:
                    users = User.objects.filter(id__in=users_ids)
                    for u in users:
                        DocumentAccessPolicy.objects.create(
                            document=document,
                            created_by=request.user,
                            is_global=False,
                            target_user=u,
                            can_view=True,
                            can_download=True,
                            can_edit=False,
                            is_active=True,
                            expires_at=None
                        )
                    description = f"Utilisateurs spécifiques ({', '.join(u.full_name for u in users)})"
                else:
                    messages.warning(request, "Aucun utilisateur sélectionné, aucune politique créée.")
                    return redirect('view_document', slug=document.slug)
            else:
                messages.error(request, "Type de diffusion non reconnu.")
                return redirect('view_document', slug=document.slug)
        
        # Journalisation
        ActivityLog.objects.create(
            user=request.user,
            action=ActivityLog.Action.SHARE,
            description=f"Permissions du document '{document.title}' mises à jour en {description}",
            document=document,
            ip_address=get_client_ip(request)
        )
        
        messages.success(request, "Permissions mises à jour avec succès !")
        return redirect('view_document', slug=document.slug)  # ou 'files'
    
    # ── GET : afficher le formulaire avec les données actuelles ──
    # Déterminer le type actuel à partir des politiques existantes
    policies = document.access_policies.filter(is_active=True)
    current_type = None
    selected_departments = []
    selected_users = []
    
    if policies.filter(is_global=True).exists():
        current_type = 'global'
    elif policies.filter(target_department__isnull=False).exists():
        current_type = 'department'
        selected_departments = list(policies.filter(target_department__isnull=False).values_list('target_department_id', flat=True))
    elif policies.filter(target_user__isnull=False).exists():
        current_type = 'specific'
        selected_users = list(policies.filter(target_user__isnull=False).values_list('target_user_id', flat=True))
    else:
        current_type = 'global'  # valeur par défaut
    
    departments = Department.objects.all()
    users = User.objects.exclude(id=request.user.id)
    
    context = {
        'document': document,
        'current_type': current_type,
        'selected_departments': selected_departments,
        'selected_users': selected_users,
        'departments': departments,
        'users': users,
        'permission_types': [
            ('global', 'Global (toute la structure)'),
            ('department', 'Département (service)'),
            ('specific', 'Spécifique (personnes)'),
        ],
    }
    return render(request, 'update_permissions.html', context)

@login_required
def preview_document(request, slug):
    """
    Prévisualisation d'un document (déchiffré).
    Utilisé pour afficher PDF, images, etc. dans le navigateur.
    """
    document = get_object_or_404(Document, slug=slug)
    user = request.user

    # Vérifier les droits d'accès
    if not user_can_access_document(user, document):
        return HttpResponse("Accès refusé", status=403)

    # Vérifier si le document a des métadonnées de chiffrement
    try:
        crypto_meta = document.crypto_meta
    except DocumentCryptoMeta.DoesNotExist:
        # Fichier non chiffré : on le sert directement
        response = HttpResponse(document.file.open(), content_type=document.file_type or 'application/octet-stream')
        response['Content-Disposition'] = f'inline; filename="{document.title}"'
        return response

    try:
        # Lire le fichier chiffré
        encrypted_blob = document.file.read()

        # Déchiffrer (même logique que download_document)
        fernet = Fernet(settings.MASTER_KEY.encode())
        wrapped_dek = crypto_meta.wrapped_dek
        iv = bytes.fromhex(crypto_meta.iv)
        tag = bytes.fromhex(crypto_meta.auth_tag)

        dek = fernet.decrypt(wrapped_dek.encode())
        ciphertext = encrypted_blob[12:-16]  # IV + Ciphertext + Tag

        cipher = AES.new(dek, AES.MODE_GCM, nonce=iv)
        decrypted_data = cipher.decrypt_and_verify(ciphertext, tag)

    except Exception as e:
        return HttpResponse(f"Erreur de déchiffrement : {str(e)}", status=500)

    # Déterminer le type MIME pour l'affichage inline
    content_type = document.file_type or 'application/octet-stream'
    response = HttpResponse(decrypted_data, content_type=content_type)
    response['Content-Disposition'] = f'inline; filename="{document.title}"'
    return response

@login_required
def view_document(request, slug):
    """Visualiser un document en ligne avec tous ses détails"""
    document = get_object_or_404(Document, slug=slug)
    user = request.user
    is_owner = (document.owner == user)

    # ── Vérifier les permissions d'accès (Zero Trust) ──────────────
    if not is_owner and not user.is_superuser:
        now = timezone.now()
        policies = document.access_policies.filter(is_active=True).filter(
            Q(expires_at__isnull=True) | Q(expires_at__gt=now)
        )
        has_access = False
        for policy in policies:
            if policy.is_global:
                has_access = True
                break
            if policy.target_user == user:
                has_access = True
                break
            if policy.target_department and UserDepartment.objects.filter(
                user=user, department=policy.target_department
            ).exists():
                has_access = True
                break
        if not has_access:
            messages.error(request, "Vous n'avez pas accès à ce document.")
            return redirect('files')
    else:
        has_access = True

    # ── Journalisation ─────────────────────────────────────────────
    ActivityLog.objects.create(
        user=user,
        action=ActivityLog.Action.VIEW,
        description=f"Consultation du document: {document.title}",
        document=document,
        ip_address=get_client_ip(request)
    )

    # ── Vérification de l'existence physique du fichier ────────────
    file_exists = False
    file_url = None
    file_type = 'unknown'
    try:
        if document.file and hasattr(document.file, 'path') and document.file.name:
            import os
            if os.path.exists(document.file.path):
                file_exists = True
                file_type = document.file.name.split('.')[-1].lower()
            else:
                messages.warning(request, "Le fichier associé à ce document est introuvable.")
    except (ValueError, OSError, AttributeError):
        messages.warning(request, "Le fichier associé à ce document est corrompu ou introuvable.")

    # ── Versions du document ──────────────────────────────────────
    versions = DocumentVersion.objects.filter(document=document).order_by('-version_number')

    # ── Politiques d'accès (pour affichage) ──────────────────────
    active_policies = document.access_policies.filter(is_active=True)
    shares = active_policies

    # ── Types de fichiers visualisables en ligne ──────────────────
    viewable_types = [
        'pdf', 'jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp',
        'mp4', 'webm', 'ogg', 'mp3', 'wav', 'm4a',
        'txt', 'md', 'py', 'js', 'html', 'css', 'json', 'xml', 'yml', 'yaml', 'sh', 'bat', 'ps1'
    ]
    can_view_inline = file_exists and file_type in viewable_types

    # 🔥 GÉNÉRER L'URL DE PRÉVISUALISATION (déchiffrée) 🔥
    if can_view_inline:
        file_url = reverse('preview_document', kwargs={'slug': document.slug})
    else:
        file_url = None  # Pas de prévisualisation pour ce type de fichier

    # ── Contexte ──────────────────────────────────────────────────
    context = {
        'document': document,
        'is_owner': is_owner,
        'can_view_inline': can_view_inline,
        'file_exists': file_exists,
        'file_type': file_type,
        'file_url': file_url,
        'versions': versions,
        'shares': shares,
        'total_versions': versions.count(),
        'category_choices': Document.Category.choices,
        'status_choices': Document.Status.choices,
        'permissions': None,
        'permission_type_choices': [],
        'users': User.objects.exclude(id=user.id),
        'departments': Department.objects.all(),
        'is_encrypted': hasattr(document, 'crypto_meta'),
    }
    return render(request, 'view_document.html', context)


@login_required
@require_http_methods(["POST"])
def update_document(request, slug):
    """Mettre à jour les informations d'un document et ses permissions (via DocumentAccessPolicy)"""
    document = get_object_or_404(Document, slug=slug, owner=request.user)
    
    # ── Mise à jour des métadonnées ──────────────────────────────
    title = request.POST.get('title')
    description = request.POST.get('description')
    category = request.POST.get('category')
    
    if title:
        document.title = title
    if description is not None:
        document.description = description
    if category:
        document.category = category
    document.save()
    
    # ── Mise à jour des permissions (si le champ est envoyé) ────
    permission_types = request.POST.getlist('permission_types')
    
    if permission_types:
        with transaction.atomic():
            # Supprimer toutes les anciennes politiques pour ce document
            document.access_policies.all().delete()
            
            # Créer les nouvelles politiques selon les types sélectionnés
            policies_created = []
            
            # 1) Global
            if 'global' in permission_types:
                DocumentAccessPolicy.objects.create(
                    document=document,
                    created_by=request.user,
                    is_global=True,
                    can_view=True,
                    can_download=True,
                    can_edit=False,
                    is_active=True,
                    expires_at=None
                )
                policies_created.append('global')
            
            # 2) Départements
            if 'department' in permission_types:
                department_ids = request.POST.getlist('departments')
                if department_ids:
                    departments = Department.objects.filter(id__in=department_ids)
                    for dept in departments:
                        DocumentAccessPolicy.objects.create(
                            document=document,
                            created_by=request.user,
                            is_global=False,
                            target_department=dept,
                            can_view=True,
                            can_download=True,
                            can_edit=False,
                            is_active=True,
                            expires_at=None
                        )
                    policies_created.append(f'départements ({departments.count()})')
                else:
                    messages.warning(request, "Vous avez sélectionné 'Département' mais aucun département choisi. Aucune politique créée pour ce type.")
            
            # 3) Utilisateurs spécifiques
            if 'specific' in permission_types:
                user_ids = request.POST.getlist('users')
                if user_ids:
                    users = User.objects.filter(id__in=user_ids)
                    for u in users:
                        DocumentAccessPolicy.objects.create(
                            document=document,
                            created_by=request.user,
                            is_global=False,
                            target_user=u,
                            can_view=True,
                            can_download=True,
                            can_edit=False,
                            is_active=True,
                            expires_at=None
                        )
                    policies_created.append(f'utilisateurs ({users.count()})')
                else:
                    messages.warning(request, "Vous avez sélectionné 'Spécifique' mais aucun utilisateur choisi. Aucune politique créée pour ce type.")
            
            # Si aucun type n'a abouti (cas de départements ou utilisateurs vides), on pourrait ne pas supprimer les anciennes ?
            # Mais ici on les a déjà supprimées ; on peut recréer au moins une politique globale par défaut ?
            # Pour rester cohérent, on laisse faire : si tout est vide, le document n'aura plus de politiques (sauf si on veut un fallback)
            # On pourrait ajouter une politique globale par défaut si aucune n'est créée, mais ce n'est pas le comportement original.
            # Je préfère laisser le document sans politique (il sera inaccessible sauf par le propriétaire).
        
        # Journalisation (mise à jour des permissions)
        ActivityLog.objects.create(
            user=request.user,
            action=ActivityLog.Action.EDIT,
            description=f"Mise à jour des permissions du document '{document.title}' : {', '.join(policies_created) if policies_created else 'aucune'}",
            document=document,
            ip_address=get_client_ip(request)
        )
    
    else:
        # Si aucun permission_types n'est envoyé, on ne touche pas aux politiques
        # On logue juste la mise à jour des métadonnées
        ActivityLog.objects.create(
            user=request.user,
            action=ActivityLog.Action.EDIT,
            description=f"Mise à jour des informations du document: {document.title}",
            document=document,
            ip_address=get_client_ip(request)
        )
    
    messages.success(request, "Document mis à jour avec succès.")
    return redirect('view_document', slug=document.slug)


@login_required
def users_list(request):
    """Liste des utilisateurs avec filtres et recherche."""
    if not request.user.is_admin_user:
        messages.error(request, "Accès non autorisé.")
        return redirect('dashboard')

    users = User.objects.all().order_by('-created_at')

    # Recherche
    search = request.GET.get('search', '')
    if search:
        users = users.filter(
            Q(email__icontains=search) |
            Q(nom__icontains=search) |
            Q(prenom__icontains=search)
        )

    # Filtres
    role = request.GET.get('role', '')
    if role:
        users = users.filter(role=role)

    status = request.GET.get('status', '')
    if status == 'active':
        users = users.filter(statut=True)
    elif status == 'inactive':
        users = users.filter(statut=False)

    department = request.GET.get('department', '')
    if department:
        users = users.filter(departments__department_id=department)

    paginator = Paginator(users, 20)
    page = request.GET.get('page', 1)
    page_obj = paginator.get_page(page)

    # Pour les filtres
    departments = Department.objects.all()
    role_choices = User.Role.choices

    context = {
        'page_obj': page_obj,
        'users': page_obj,
        'departments': departments,
        'role_choices': role_choices,
        'search': search,
        'role_filter': role,
        'status_filter': status,
        'department_filter': department,
    }
    return render(request, 'users.html', context)


@login_required
def user_create(request):
    """Créer un nouvel utilisateur (admin uniquement)."""
    if not request.user.is_admin_user:
        messages.error(request, "Accès non autorisé.")
        return redirect('dashboard')

    departments = Department.objects.all()
    role_choices = User.Role.choices

    if request.method == 'POST':
        email = request.POST.get('email', '').strip().lower()
        nom = request.POST.get('nom', '').strip()
        prenom = request.POST.get('prenom', '').strip()
        password = request.POST.get('password', '')
        password_confirm = request.POST.get('password_confirm', '')
        role = request.POST.get('role', User.Role.USER)
        statut = request.POST.get('statut') == 'on'

        # Validations
        errors = []
        if not email:
            errors.append("L'email est obligatoire.")
        if User.objects.filter(email=email).exists():
            errors.append("Un utilisateur avec cet email existe déjà.")
        if not nom:
            errors.append("Le nom est obligatoire.")
        if not prenom:
            errors.append("Le prénom est obligatoire.")
        if not password:
            errors.append("Le mot de passe est obligatoire.")
        if len(password) < 8:
            errors.append("Le mot de passe doit contenir au moins 8 caractères.")
        if password != password_confirm:
            errors.append("Les mots de passe ne correspondent pas.")

        if errors:
            for err in errors:
                messages.error(request, err)
            return render(request, 'user/user_create.html', {
                'departments': departments,
                'role_choices': role_choices,
                'form_data': request.POST,
            })

        # Création de l'utilisateur
        user = User.objects.create_user(
            email=email,
            password=password,
            nom=nom,
            prenom=prenom,
            role=role,
            statut=statut,
        )

        # Association aux départements
        dept_ids = request.POST.getlist('departments')
        for dept_id in dept_ids:
            if dept_id:
                try:
                    dept = Department.objects.get(id=dept_id)
                    UserDepartment.objects.get_or_create(
                        user=user,
                        department=dept,
                        defaults={'role': UserDepartment.Role.MEMBER}
                    )
                except Department.DoesNotExist:
                    pass

        messages.success(request, f"Utilisateur {user.full_name} créé avec succès.")
        return redirect('users_list')

    return render(request, 'user_create.html', {
        'departments': departments,
        'role_choices': role_choices,
    })


@login_required
def user_detail(request, user_id):
    """Détail d'un utilisateur (admin uniquement)."""
    if not request.user.is_admin_user:
        messages.error(request, "Accès non autorisé.")
        return redirect('dashboard')

    user = get_object_or_404(User, id=user_id)
    departments = UserDepartment.objects.filter(user=user).select_related('department')

    context = {
        'target_user': user,
        'departments': departments,
        'is_self': user.id == request.user.id,
    }
    return render(request, 'user_detail.html', context)


@login_required
@require_http_methods(["POST"])
def user_block(request, user_id):
    """Bloquer ou débloquer un utilisateur."""
    if not request.user.is_admin_user:
        return JsonResponse({'error': 'Non autorisé'}, status=403)

    target = get_object_or_404(User, id=user_id)
    if target.id == request.user.id:
        return JsonResponse({'error': 'Vous ne pouvez pas vous bloquer vous-même.'}, status=400)

    action = request.POST.get('action', 'block')
    if action == 'block':
        target.statut = False
        messages.success(request, f"Utilisateur {target.full_name} bloqué.")
    else:
        target.statut = True
        messages.success(request, f"Utilisateur {target.full_name} débloqué.")
    target.save()
    return redirect('users_list')


@login_required
@require_http_methods(["POST"])
def user_delete(request, user_id):
    """Supprimer un utilisateur."""
    if not request.user.is_admin_user:
        return JsonResponse({'error': 'Non autorisé'}, status=403)

    target = get_object_or_404(User, id=user_id)
    if target.id == request.user.id:
        return JsonResponse({'error': 'Vous ne pouvez pas vous supprimer vous-même.'}, status=400)

    name = target.full_name
    target.delete()
    messages.success(request, f"Utilisateur {name} supprimé.")
    return redirect('users_list')


@login_required
@require_http_methods(["POST"])
def create_department_ajax(request):
    """Ajouter un département via AJAX (mini-box flottante)."""
    if not request.user.is_admin_user:
        return JsonResponse({'error': 'Non autorisé'}, status=403)

    name = request.POST.get('name', '').strip()
    if not name:
        return JsonResponse({'error': 'Le nom du département est requis.'}, status=400)

    if Department.objects.filter(name__iexact=name).exists():
        return JsonResponse({'error': 'Ce département existe déjà.'}, status=400)

    dept = Department.objects.create(name=name)
    return JsonResponse({
        'success': True,
        'id': dept.id,
        'name': dept.name,
    })

@login_required
def admin_approve_requests(request):
    if not request.user.is_admin_user:
        messages.error(request, "Accès non autorisé.")
        return redirect('dashboard')

    pending_requests = RemoteAccessRequest.objects.filter(status='pending').order_by('-requested_at')

    if request.method == 'POST':
        request_id = request.POST.get('request_id')
        action = request.POST.get('action')  # 'approve' ou 'reject'

        try:
            access_req = RemoteAccessRequest.objects.get(id=request_id, status='pending')
            if action == 'approve':
                access_req.status = 'approved'
                access_req.reviewed_by = request.user
                access_req.reviewed_at = timezone.now()
                access_req.save()

                # Ajouter l'IP à la liste des IP autorisées pour cet utilisateur (ou plage)
                AllowedIPRange.objects.get_or_create(
                    user=access_req.user,
                    ip_range=access_req.ip_address,  # on autorise cette IP précise
                    defaults={'is_active': True, 'description': f"Approuvé par {request.user.email} le {timezone.now()}"}
                )

                messages.success(request, f"✅ Accès approuvé pour {access_req.user.email} depuis {access_req.ip_address}.")
            elif action == 'reject':
                access_req.status = 'rejected'
                access_req.reviewed_by = request.user
                access_req.reviewed_at = timezone.now()
                access_req.save()
                messages.warning(request, f"❌ Accès rejeté pour {access_req.user.email} depuis {access_req.ip_address}.")
        except RemoteAccessRequest.DoesNotExist:
            messages.error(request, "Demande introuvable ou déjà traitée.")

        return redirect('admin_approve_requests')

    context = {
        'pending_requests': pending_requests,
    }
    return render(request, 'admin_approve_requests.html', context)

@login_required
@never_cache
def settings_view(request):
    """
    Page des paramètres de l'utilisateur.
    Affiche les informations personnelles et la gestion de la 2FA.
    """
    user = request.user

    # Récupérer le statut 2FA
    mfa_enabled = user.mfa_enabled

    # Gérer la désactivation via POST (si le bouton est cliqué)
    if request.method == 'POST' and 'disable_2fa' in request.POST:
        password = request.POST.get('password')
        if not user.check_password(password):
            messages.error(request, 'Mot de passe incorrect pour désactiver la 2FA.')
        else:
            # Désactiver la 2FA
            user.mfa_enabled = False
            user.mfa_secret = None
            user.save(update_fields=['mfa_enabled', 'mfa_secret'])
            messages.success(request, 'La double authentification a été désactivée avec succès.')
        return redirect('settings')

    # Si l'utilisateur vient d'activer la 2FA (message de succès)
    if '2fa_activated' in request.GET:
        messages.success(request, 'Double authentification activée avec succès !')

    context = {
        'user': user,
        'mfa_enabled': mfa_enabled,
    }
    return render(request, 'settings.html', context)

@login_required
@require_http_methods(["POST"])
def upload_new_version(request, slug):
    """Uploader une nouvelle version d'un document"""
    import os
    
    document = get_object_or_404(Document, slug=slug, owner=request.user)
    
    new_file = request.FILES.get('new_file')
    version_note = request.POST.get('version_note', '')
    changes_summary = request.POST.get('changes_summary', '')
    
    if not new_file:
        messages.error(request, "Veuillez sélectionner un fichier.")
        return redirect('view_document', slug=document.slug)
    
    # Validation du type de fichier
    allowed_types = ['.pdf', '.docx', '.zip', '.xlsx', '.png', '.jpg', '.jpeg', '.txt', '.md', '.pptx']
    file_ext = os.path.splitext(new_file.name)[1].lower()
    if file_ext not in allowed_types:
        messages.error(request, f"Type de fichier non supporté: {file_ext}")
        return redirect('view_document', slug=document.slug)
    
    # Validation de la taille
    if new_file.size > 100 * 1024 * 1024:
        messages.error(request, "Fichier trop volumineux (max 100 MB)")
        return redirect('view_document', slug=document.slug)
    
    # Récupérer la prochaine version numéro
    last_version = document.versions.order_by('-version_number').first()
    current_version_number = (last_version.version_number if last_version else 0) + 1
    
    # ✅ Sauvegarder l'ancienne version (si elle existe)
    old_file_saved = False
    old_file_path = None
    
    try:
        if document.file and hasattr(document.file, 'path') and document.file.name:
            if os.path.exists(document.file.path):
                # Sauvegarder la version actuelle dans DocumentVersion
                DocumentVersion.objects.create(
                    document=document,
                    version_number=current_version_number,
                    file=document.file,  # Copie l'ancien fichier
                    file_size=document.file_size,
                    uploaded_by=request.user,
                    note=version_note,
                    changes_summary=changes_summary
                )
                old_file_saved = True
    except (ValueError, OSError, AttributeError) as e:
        print(f"Erreur lors de la sauvegarde de l'ancienne version: {e}")
    
    # ✅ Mettre à jour le document avec le nouveau fichier
    # Supprimer l'ancien fichier physique
    if old_file_saved and document.file:
        try:
            document.file.delete(save=False)
        except:
            pass
    
    # Assigner le nouveau fichier
    document.file = new_file
    document.file_size = new_file.size
    document.file_type = new_file.content_type or 'application/octet-stream'
    document.updated_at = timezone.now()
    document.save()  # ← Ceci sauvegarde le nouveau fichier sur le disque
    
    # Journalisation
    if old_file_saved:
        ActivityLog.objects.create(
            user=request.user,
            action=ActivityLog.Action.EDIT,
            description=f"Nouvelle version v{current_version_number + 1} du document: {document.title}",
            document=document,
            ip_address=get_client_ip(request)
        )
        messages.success(request, f"Nouvelle version du document ajoutée avec succès (v{current_version_number + 1})")
    else:
        ActivityLog.objects.create(
            user=request.user,
            action=ActivityLog.Action.EDIT,
            description=f"Mise à jour du document: {document.title}",
            document=document,
            ip_address=get_client_ip(request)
        )
        messages.success(request, f"Document mis à jour avec succès")
    
    return redirect('view_document', slug=document.slug)


@login_required
@require_http_methods(["POST"])
def delete_version(request, slug, version_id):
    """Supprimer une version d'un document"""
    document = get_object_or_404(Document, slug=slug, owner=request.user)
    version = get_object_or_404(DocumentVersion, id=version_id, document=document)
    
    # Vérifier qu'on ne supprime pas la version courante
    if document.versions.count() > 1:
        version.file.delete()
        version.delete()
        messages.success(request, f"Version v{version.version_number} supprimée avec succès.")
    else:
        messages.error(request, "Impossible de supprimer la seule version du document.")
    
    return redirect('view_document', slug=document.slug)


@login_required
def document_versions(request, slug):
    """Afficher l'historique des versions d'un document"""
    document = get_object_or_404(Document, slug=slug, owner=request.user)
    versions = DocumentVersion.objects.filter(document=document).order_by('-version_number')
    
    context = {
        'document': document,
        'versions': versions,
        'current_version': versions.first(),
    }
    return render(request, 'document_versions.html', context)


@login_required
def restore_version(request, version_id):
    """Restaurer une version antérieure"""
    version = get_object_or_404(DocumentVersion, id=version_id)
    document = version.document
    
    # Vérifier que l'utilisateur est le propriétaire
    if document.owner != request.user:
        messages.error(request, "Vous n'êtes pas autorisé à restaurer ce document.")
        return redirect('files')
    
    # Récupérer le fichier de l'ancienne version
    old_file = version.file
    
    if not old_file or not old_file.name:
        messages.error(request, "Le fichier de cette version est introuvable.")
        return redirect('document_versions', slug=document.slug)
    
    try:
        # Ouvrir le fichier de l'ancienne version
        old_file.open('rb')
        file_content = old_file.read()
        old_file.close()
        
        
        # Créer un nouveau fichier avec le contenu de l'ancienne version
        new_file = ContentFile(file_content, name=old_file.name)
        
        # Créer une nouvelle version (l'ancienne devient une version antérieure)
        current_version_number = document.versions.count() + 1
        
        # Sauvegarder la version actuelle comme historique
        DocumentVersion.objects.create(
            document=document,
            version_number=current_version_number,
            file=document.file,
            file_size=document.file_size,
            uploaded_by=request.user,
            note=f"Restauration de la version v{version.version_number}",
            changes_summary=f"Restauration d'une version antérieure (v{version.version_number})"
        )
        
        # Restaurer l'ancienne version comme version courante
        document.file = new_file
        document.file_size = new_file.size
        document.updated_at = timezone.now()
        document.save()
        
        ActivityLog.objects.create(
            user=request.user,
            action=ActivityLog.Action.EDIT,
            description=f"Restauration du document '{document.title}' à la version v{version.version_number}",
            document=document,
            ip_address=get_client_ip(request)
        )
        
        messages.success(request, f"Version v{version.version_number} restaurée avec succès.")
        
    except Exception as e:
        messages.error(request, f"Erreur lors de la restauration: {str(e)}")
    
    return redirect('document_versions', slug=document.slug)

@login_required
def backup_management(request):
    """Interface de gestion des sauvegardes (admin uniquement)"""
    if not request.user.is_admin_user:
        messages.error(request, "Accès non autorisé.")
        return redirect('dashboard')
    
    backup_dir = os.path.join(settings.BASE_DIR, 'backups')
    backups = []
    
    if os.path.exists(backup_dir):
        for item in os.listdir(backup_dir):
            if item.endswith('.zip') or (os.path.isdir(os.path.join(backup_dir, item)) and item.startswith('backup_')):
                item_path = os.path.join(backup_dir, item)
                backups.append({
                    'name': item,
                    'size': os.path.getsize(item_path) if os.path.isfile(item_path) else self.get_dir_size(item_path),
                    'modified': datetime.fromtimestamp(os.path.getmtime(item_path)),
                    'is_dir': os.path.isdir(item_path)
                })
    
    backups.sort(key=lambda x: x['modified'], reverse=True)
    
    return render(request, 'backup_management.html', {
        'backups': backups,
        'backup_dir': backup_dir
    })


def get_dir_size(path):
    total = 0
    for dirpath, dirnames, filenames in os.walk(path):
        for f in filenames:
            fp = os.path.join(dirpath, f)
            total += os.path.getsize(fp)
    return total


@login_required
def create_backup(request):
    """Déclencher une sauvegarde manuelle"""
    if not request.user.is_admin_user:
        return JsonResponse({'error': 'Non autorisé'}, status=403)
    
    from django.core.management import call_command
    import subprocess
    
    try:
        call_command('auto_backup')
        return JsonResponse({'success': True, 'message': 'Sauvegarde créée avec succès'})
    except Exception as e:
        return JsonResponse({'error': str(e)}, status=500)


@login_required
def download_backup(request, backup_name):
    """Télécharger une sauvegarde"""
    if not request.user.is_admin_user:
        messages.error(request, "Accès non autorisé.")
        return redirect('dashboard')
    
    backup_dir = os.path.join(settings.BASE_DIR, 'backups')
    backup_path = os.path.join(backup_dir, backup_name)
    
    if not os.path.exists(backup_path):
        messages.error(request, "Sauvegarde introuvable.")
        return redirect('backup_management')
    
    if os.path.isfile(backup_path):
        response = FileResponse(open(backup_path, 'rb'))
        response['Content-Disposition'] = f'attachment; filename="{backup_name}"'
        return response
    else:
        # Compresser le dossier
        import zipfile
        import tempfile
        
        zip_path = os.path.join(tempfile.gettempdir(), f'{backup_name}.zip')
        with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as zipf:
            for root, dirs, files in os.walk(backup_path):
                for file in files:
                    file_path = os.path.join(root, file)
                    arcname = os.path.relpath(file_path, backup_path)
                    zipf.write(file_path, arcname)
        
        response = FileResponse(open(zip_path, 'rb'))
        response['Content-Disposition'] = f'attachment; filename="{backup_name}.zip"'
        return response

@login_required
def audit_dashboard(request):
    """Tableau de bord SIEM."""
    if not request.user.is_admin_user:
        messages.error(request, "Accès non autorisé.")
        return redirect('dashboard')

    logs = ActivityLog.objects.all().order_by('-created_at')

    # Filtres
    user_filter = request.GET.get('user', '')
    ip_filter = request.GET.get('ip', '')
    action_filter = request.GET.get('action', '')
    status_filter = request.GET.get('status', '')
    date_from = request.GET.get('date_from', '')
    date_to = request.GET.get('date_to', '')

    if user_filter:
        logs = logs.filter(user__email__icontains=user_filter)
    if ip_filter:
        logs = logs.filter(ip_address__icontains=ip_filter)
    if action_filter:
        logs = logs.filter(action=action_filter)
    if status_filter == 'success':
        # logs où la description contient "succès" ou "réussie"
        logs = logs.filter(description__icontains='succès') | logs.filter(description__icontains='réussie')
    elif status_filter == 'failure':
        # logs où la description contient "échec" ou "invalide"
        logs = logs.filter(description__icontains='échec') | logs.filter(description__icontains='invalide')
    if date_from:
        logs = logs.filter(created_at__gte=date_from)
    if date_to:
        logs = logs.filter(created_at__lte=date_to)

    paginator = Paginator(logs, 20)
    page = request.GET.get('page', 1)
    page_obj = paginator.get_page(page)

    total_logs = ActivityLog.objects.count()
    recent_failures = ActivityLog.objects.filter(
        description__icontains='échec',
        created_at__gte=timezone.now() - timedelta(hours=24)
    ).count()

    action_stats = ActivityLog.objects.values('action').annotate(count=models.Count('action')).order_by('-count')

    context = {
        'logs': page_obj,
        'page_obj': page_obj,
        'actions': ActivityLog.Action.choices,
        'user_filter': user_filter,
        'ip_filter': ip_filter,
        'action_filter': action_filter,
        'status_filter': status_filter,
        'date_from': date_from,
        'date_to': date_to,
        'total_logs': total_logs,
        'recent_failures': recent_failures,
        'action_stats': action_stats,
        'alerts': [],  # À remplir avec vos alertes SIEM
    }
    return render(request, 'audit.html', context)


@login_required
def audit_log_detail(request, log_id):
    """Détail d'un log d'audit avec géolocalisation IP."""
    if not request.user.is_admin_user:
        messages.error(request, "Accès non autorisé")
        return redirect('dashboard')
    
    log = get_object_or_404(ActivityLog, id=log_id)
    
    # Obtenir les infos de géolocalisation
    geo_info = get_ip_info(log.ip_address) if log.ip_address else None
    
    # Vérifier s'il y a des logs similaires (même IP, même action)
    similar_logs = ActivityLog.objects.filter(
        ip_address=log.ip_address,
        action=log.action,
        created_at__gte=log.created_at - timedelta(minutes=5),
        created_at__lte=log.created_at + timedelta(minutes=5)
    ).exclude(id=log.id).order_by('-created_at')[:10]
    
    context = {
        'log': log,
        'geo_info': geo_info,
        'similar_logs': similar_logs,
    }
    return render(request, 'audit_detail.html', context)


@login_required
def audit_log_api(request):
    """API pour charger les logs en AJAX (utilisé pour les mises à jour en temps réel)."""
    if not request.user.is_admin_user:
        return JsonResponse({'error': 'Non autorisé'}, status=403)
    
    # On va juste retourner les 50 derniers logs
    logs = ActivityLog.objects.all().select_related('user', 'document').order_by('-created_at')[:50]
    data = []
    for log in logs:
        geo = get_ip_info(log.ip_address) if log.ip_address else None
        data.append({
            'id': log.id,
            'timestamp': log.created_at.strftime('%Y-%m-%d %H:%M:%S'),
            'user': str(log.user) if log.user else 'Système',
            'action': log.get_action_display(),
            'document': log.document.title if log.document else '-',
            'ip': log.ip_address or '-',
            'country': geo.get('country', 'N/A') if geo else 'N/A',
            'description': log.description or '',
        })
    return JsonResponse({'logs': data})


@login_required
def audit_export_csv(request):
    """Export des logs filtrés en CSV."""
    if not request.user.is_admin_user:
        messages.error(request, "Accès non autorisé")
        return redirect('dashboard')
    
    # Récupérer les filtres (même logique que dans audit_dashboard)
    action_filter = request.GET.get('action', '')
    date_from = request.GET.get('date_from', '')
    date_to = request.GET.get('date_to', '')
    user_filter = request.GET.get('user', '')
    ip_filter = request.GET.get('ip', '')
    status_filter = request.GET.get('status', '')
    
    logs = ActivityLog.objects.all().select_related('user', 'document').order_by('-created_at')
    
    if action_filter:
        logs = logs.filter(action=action_filter)
    if date_from:
        logs = logs.filter(created_at__gte=date_from)
    if date_to:
        logs = logs.filter(created_at__lte=date_to)
    if user_filter:
        logs = logs.filter(Q(user__email__icontains=user_filter) | Q(user__nom__icontains=user_filter))
    if ip_filter:
        logs = logs.filter(ip_address__icontains=ip_filter)
    if status_filter == 'success':
        logs = logs.filter(description__icontains='réussie')
    elif status_filter == 'failure':
        logs = logs.filter(Q(description__icontains='échec') | Q(description__icontains='bloqué'))
    
    # Créer la réponse CSV
    response = HttpResponse(content_type='text/csv; charset=utf-8')
    response['Content-Disposition'] = 'attachment; filename="audit_logs.csv"'
    response.write('\ufeff')
    
    writer = csv.writer(response, delimiter=';')
    writer.writerow(['Date', 'Utilisateur', 'Action', 'Document', 'IP Address', 'Pays', 'Description'])
    
    for log in logs[:10000]:
        geo = get_ip_info(log.ip_address) if log.ip_address else None
        writer.writerow([
            log.created_at.strftime('%Y-%m-%d %H:%M:%S'),
            str(log.user) if log.user else 'Système',
            log.get_action_display(),
            log.document.title if log.document else '-',
            log.ip_address or '-',
            geo.get('country', 'N/A') if geo else 'N/A',
            log.description or '-'
        ])
    
    return response


# Fonction de vérification des alertes SIEM
def check_security_alerts():
    """
    Fonction à appeler périodiquement (via cron ou Celery) pour détecter des attaques potentielles.
    """
    now = timezone.now()
    # 1. Brute-force : plus de 5 échecs de connexion en 5 min par IP
    time_limit = now - timedelta(minutes=5)
    brute_force_ips = ActivityLog.objects.filter(
        action='login',
        created_at__gte=time_limit,
        description__icontains='échec'
    ).values('ip_address').annotate(count=Count('id')).filter(count__gte=5)
    
    for entry in brute_force_ips:
        ip = entry['ip_address']
        # Vérifier si une notification a déjà été envoyée pour cette IP récemment (dans les 30 min)
        recent_notif = Notification.objects.filter(
            title__icontains='Brute-force',
            message__icontains=ip,
            created_at__gte=now - timedelta(minutes=30)
        ).exists()
        if not recent_notif:
            admins = User.objects.filter(is_staff=True)
            for admin in admins:
                Notification.objects.create(
                    user=admin,
                    title="🚨 Alerte brute-force détectée",
                    message=f"L'IP {ip} a tenté de se connecter {entry['count']} fois en 5 minutes.",
                    type=Notification.Type.DANGER
                )
    
    # 2. DOS/DDOS : plus de 100 requêtes (VIEW, DOWNLOAD) en 1 min par IP
    time_limit2 = now - timedelta(minutes=1)
    dos_ips = ActivityLog.objects.filter(
        action__in=['view', 'download'],
        created_at__gte=time_limit2
    ).values('ip_address').annotate(count=Count('id')).filter(count__gte=100)
    
    for entry in dos_ips:
        ip = entry['ip_address']
        recent_notif = Notification.objects.filter(
            title__icontains='DOS',
            message__icontains=ip,
            created_at__gte=now - timedelta(minutes=30)
        ).exists()
        if not recent_notif:
            admins = User.objects.filter(is_staff=True)
            for admin in admins:
                Notification.objects.create(
                    user=admin,
                    title="🚨 Alerte DOS/DDOS détectée",
                    message=f"L'IP {ip} a effectué {entry['count']} requêtes en 1 minute.",
                    type=Notification.Type.DANGER
                )

# @login_required
# def export_audit_page(request):
#     """Page d'export des journaux d'audit"""
#     if not request.user.is_admin_user:
#         messages.error(request, "Accès non autorisé")
#         return redirect('dashboard')
    
#     actions = ActivityLog.Action.choices
    
#     context = {
#         'actions': actions,
#     }
#     return render(request, 'export_audit.html', context)


@login_required
def export_audit_logs(request):
    """Export des journaux d'audit en CSV"""
    if not request.user.is_admin_user:
        messages.error(request, "Accès non autorisé")
        return redirect('dashboard')
    
    # Récupérer les filtres
    action_filter = request.GET.get('action', '')
    date_from = request.GET.get('date_from', '')
    date_to = request.GET.get('date_to', '')
    user_filter = request.GET.get('user', '')
    
    logs = ActivityLog.objects.all().order_by('-created_at')
    
    if action_filter:
        logs = logs.filter(action=action_filter)
    if date_from:
        logs = logs.filter(created_at__gte=date_from)
    if date_to:
        logs = logs.filter(created_at__lte=date_to)
    if user_filter:
        logs = logs.filter(user__email__icontains=user_filter)
    
    # Créer la réponse CSV
    response = HttpResponse(content_type='text/csv; charset=utf-8')
    response['Content-Disposition'] = 'attachment; filename="audit_logs.csv"'
    
    # Ajouter BOM pour UTF-8 (compatibilité Excel)
    response.write('\ufeff')
    
    writer = csv.writer(response, delimiter=';')
    writer.writerow(['Date', 'Utilisateur', 'Action', 'Document', 'IP Address', 'Description'])
    
    for log in logs:
        writer.writerow([
            log.created_at.strftime('%Y-%m-%d %H:%M:%S'),
            str(log.user) if log.user else 'Système',
            log.get_action_display(),
            log.document.title if log.document else '-',
            log.ip_address or '-',
            log.description or '-'
        ])
    
    return response

@login_required
def notifications_view(request):
    """Page listant toutes les notifications de l'utilisateur."""
    user = request.user
    notifications = Notification.objects.filter(user=user).order_by('-created_at')

    # Marquer toutes comme lues
    if request.GET.get('mark_read'):
        notifications.update(is_read=True)
        messages.success(request, "Toutes les notifications ont été marquées comme lues.")
        return redirect('notifications')

    paginator = Paginator(notifications, 20)
    page = request.GET.get('page')
    page_obj = paginator.get_page(page)

    context = {
        'page_obj': page_obj,
        'notifications': page_obj,
    }
    return render(request, 'notifications.html', context)


@login_required
def get_notifications_api(request):
    """API pour le widget de notifications (5 dernières)."""
    user = request.user
    notifications = Notification.objects.filter(user=user).order_by('-created_at')[:5]
    data = []
    for n in notifications:
        data.append({
            'id': n.id,
            'title': n.title,
            'message': n.message,
            'type': n.type,
            'is_read': n.is_read,
            'created_at': n.created_at.strftime('%d/%m/%Y %H:%M'),
        })
    unread_count = Notification.objects.filter(user=user, is_read=False).count()
    return JsonResponse({
        'notifications': data,
        'unread_count': unread_count
    })


@login_required
@require_http_methods(["POST"])
def mark_notification_read(request):
    notification_id = request.POST.get('id')
    try:
        notification = Notification.objects.get(id=notification_id, user=request.user)
        notification.is_read = True
        notification.save()
    except Notification.DoesNotExist:
        pass
    return redirect('notifications')  # ou redirect(request.META.get('HTTP_REFERER', 'notifications'))
