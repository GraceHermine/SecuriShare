from django.shortcuts import render

# Create your views here.
import random
import string
import pyotp
import qrcode
from io import BytesIO
import base64   
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from django.views.decorators.http import require_http_methods
from django.views.decorators.cache import never_cache
from datetime import timedelta

from user.models import ActivityLog

from .models import RemoteAccessRequest, User, LoginAttempt, PasswordResetCode   


# ════════════════════════════════════════════════════════
# HELPERS INTERNES
# ════════════════════════════════════════════════════════

def get_client_ip(request):
    """Récupère l'IP réelle du client (compatible reverse proxy)."""
    forwarded = request.META.get('HTTP_X_FORWARDED_FOR')
    if forwarded:
        return forwarded.split(',')[0].strip()
    return request.META.get('REMOTE_ADDR', '127.0.0.1')


def is_brute_force(email, ip):
    """
    Bloque si :
      - 5+ échecs sur le même email en 15 min, OU
      - 10+ échecs depuis la même IP en 15 min.
    """
    since = timezone.now() - timedelta(minutes=15)
    by_email = LoginAttempt.objects.filter(
        email=email, success=False, created_at__gte=since
    ).count()
    by_ip = LoginAttempt.objects.filter(
        ip_address=ip, success=False, created_at__gte=since
    ).count()
    return by_email >= 5 or by_ip >= 10


def remaining_attempts(email):
    """Retourne le nombre de tentatives restantes avant blocage (max 5)."""
    since = timezone.now() - timedelta(minutes=15)
    failed = LoginAttempt.objects.filter(
        email=email, success=False, created_at__gte=since
    ).count()
    return max(0, 5 - failed)


def log_attempt(request, email, success, user=None):
    """Enregistre une tentative de connexion dans LoginAttempt."""
    LoginAttempt.objects.create(
        user=user,
        email=email,
        ip_address=get_client_ip(request),
        user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
        success=success,
    )


def log_activity(user, action, request=None, description='', document=None):
    """Crée une entrée dans le journal ActivityLog."""
    ActivityLog.objects.create(
        user=user,
        action=action,
        description=description,
        document=document,
        ip_address=get_client_ip(request) if request else None,
    )


def generate_otp(length=6):
    """Génère un code OTP numérique aléatoire."""
    import random
    import string
    return ''.join(random.choices(string.digits, k=length))


def get_or_create_otp_secret(user):
    """Récupère ou génère un secret TOTP pour l'utilisateur."""
    if user.mfa_secret:
        return user.mfa_secret
    secret = pyotp.random_base32()
    user.mfa_secret = secret
    user.save(update_fields=['mfa_secret'])
    return secret


def verify_totp_code(user, code):
    """Vérifie un code TOTP pour l'utilisateur."""
    if not user.mfa_secret:
        return False
    totp = pyotp.TOTP(user.mfa_secret)
    return totp.verify(code)


def generate_qr_code(user):
    """Génère un QR code pour l'activation de la 2FA."""
    secret = get_or_create_otp_secret(user)
    totp = pyotp.TOTP(secret)
    uri = totp.provisioning_uri(user.email, issuer_name="SecuriShare")
    
    qr = qrcode.make(uri)
    buffered = BytesIO()
    qr.save(buffered, format="PNG")
    qr_base64 = base64.b64encode(buffered.getvalue()).decode()
    
    return qr_base64, secret


# ════════════════════════════════════════════════════════
# VUE 1 — CONNEXION (avec logs étendus)
# ════════════════════════════════════════════════════════

@never_cache
@require_http_methods(["GET", "POST"])
def login_view(request):
    """
    Connexion par email + mot de passe + 2FA (TOTP).
    """
    if request.user.is_authenticated:
        return redirect('dashboard')

    context = {}

    # ── Vérification si on vient de la phase 2FA ──────────────
    if request.session.get('2fa_pending_user_id') and request.method == 'GET':
        user_id = request.session.get('2fa_pending_user_id')
        try:
            user = User.objects.get(id=user_id)
            return render(request, 'login_2fa.html', {
                'user': user,
                'email': user.email,
                'show_2fa': True
            })
        except User.DoesNotExist:
            request.session.pop('2fa_pending_user_id', None)

    if request.method == 'POST':
        # ── Validation 2FA ──────────────────────────────────────
        if request.POST.get('2fa_code') and request.session.get('2fa_pending_user_id'):
            user_id = request.session.get('2fa_pending_user_id')
            try:
                user = User.objects.get(id=user_id)
                code = request.POST.get('2fa_code', '').strip()
                
                if verify_totp_code(user, code):
                    login(request, user)
                    request.session.pop('2fa_pending_user_id', None)
                    remember = request.session.get('2fa_remember', False)
                    request.session.set_expiry(60 * 60 * 24 * 30 if remember else 0)

                    log_attempt(request, user.email, success=True, user=user)
                    log_activity(
                        user, ActivityLog.Action.LOGIN, request,
                        description=f'Connexion 2FA réussie depuis {get_client_ip(request)}'
                    )

                    messages.success(request, f'Bienvenue, {user.full_name} !')
                    next_url = request.GET.get('next') or 'dashboard'
                    if 'settings' in next_url or next_url == 'settings':
                        next_url = 'dashboard'
                    return redirect(next_url)
                else:
                    # 🔥 Log d'échec 2FA
                    log_activity(
                        user, ActivityLog.Action.LOGIN, request,
                        description=f'Échec de validation 2FA (code invalide) pour {user.email} depuis {get_client_ip(request)}'
                    )
                    messages.error(request, 'Code d\'authentification invalide. Veuillez réessayer.')
                    return render(request, 'login_2fa.html', {
                        'user': user,
                        'email': user.email,
                        'show_2fa': True
                    })
            except User.DoesNotExist:
                request.session.pop('2fa_pending_user_id', None)
                messages.error(request, 'Session expirée. Veuillez vous reconnecter.')
                return redirect('login')

        # ── Phase 1 : Authentification classique ──────────────
        email = request.POST.get('email', '').strip().lower()
        password = request.POST.get('password', '')
        remember = request.POST.get('remember', False)
        ip = get_client_ip(request)

        context['email'] = email

        # ── Validation des champs ──────────────────────────────
        if not email or not password:
            messages.error(request, 'Veuillez renseigner votre email et votre mot de passe.')
            return render(request, 'login.html', context)

        # ── Protection brute-force ─────────────────────────────
        if is_brute_force(email, ip):
            log_attempt(request, email, success=False)
            # 🔥 Log d'activité pour le blocage brute-force
            log_activity(
                None, ActivityLog.Action.LOGIN, request,
                description=f'Blocage temporaire pour {email} (brute-force) depuis {ip}'
            )
            messages.error(
                request,
                'Accès temporairement bloqué suite à trop de tentatives échouées. '
                'Réessayez dans 15 minutes.'
            )
            context['blocked'] = True
            return render(request, 'login.html', context)

        # ── Authentification ────────────────────────────────────
        user = authenticate(request, username=email, password=password)

        if user is not None:
            # Compte désactivé
            if not user.statut:
                log_attempt(request, email, success=False, user=user)
                log_activity(
                    user, ActivityLog.Action.LOGIN, request,
                    description=f'Tentative de connexion sur compte désactivé {user.email} depuis {ip}'
                )
                messages.error(
                    request,
                    'Votre compte est désactivé. Contactez votre administrateur.'
                )
                return render(request, 'login.html', context)

            # ── Vérification 2FA ──────────────────────────────
            if user.mfa_enabled and user.mfa_secret:
                request.session['2fa_pending_user_id'] = user.id
                request.session['2fa_remember'] = remember
                messages.info(request, f'Bonjour {user.full_name}, veuillez saisir votre code d\'authentification.')
                return render(request, 'login_2fa.html', {
                    'user': user,
                    'email': user.email,
                    'show_2fa': True
                })

            # ✅ Pas de 2FA → connexion directe
            login(request, user)
            request.session.set_expiry(60 * 60 * 24 * 30 if remember else 0)

            log_attempt(request, email, success=True, user=user)
            log_activity(
                user, ActivityLog.Action.LOGIN, request,
                description=f'Connexion depuis {ip}'
            )

            messages.success(request, f'Bienvenue, {user.full_name} !')
            next_url = request.GET.get('next') or 'dashboard'
            if 'settings' in next_url or next_url == 'settings':
                next_url = 'dashboard'
            return redirect(next_url)

        else:
            # ❌ Échec
            try:
                failed_user = User.objects.get(email=email)
            except User.DoesNotExist:
                failed_user = None

            log_attempt(request, email, success=False, user=failed_user)

            left = remaining_attempts(email)
            if left > 0:
                messages.error(
                    request,
                    f'Email ou mot de passe incorrect. '
                    f'Il vous reste {left} tentative(s) avant blocage temporaire.'
                )
            else:
                messages.error(
                    request,
                    'Trop de tentatives échouées. Accès bloqué pendant 15 minutes.'
                )

    return render(request, 'login.html', context)


# ════════════════════════════════════════════════════════
# VUE 2 — ACTIVATION 2FA (avec logs)
# ════════════════════════════════════════════════════════

@login_required
def setup_2fa_view(request):
    """
    Vue d'activation de la 2FA pour l'utilisateur connecté.
    Affiche un QR code à scanner avec Google Authenticator.
    """
    user = request.user

    if user.mfa_enabled:
        messages.info(request, 'La double authentification est déjà activée sur votre compte.')
        return redirect('dashboard')

    qr_base64, secret = generate_qr_code(user)

    if request.method == 'POST':
        code = request.POST.get('code', '').strip()

        if not code:
            messages.error(request, 'Veuillez saisir le code à 6 chiffres.')
            return render(request, 'setup_2fa.html', {
                'qr_code': qr_base64,
                'secret': secret
            })

        if verify_totp_code(user, code):
            user.mfa_enabled = True
            user.save(update_fields=['mfa_enabled'])
            # 🔥 Log d'activation 2FA
            log_activity(
                user, ActivityLog.Action.MFA_ENABLED, request,
                description=f'Activation de la 2FA pour {user.email} depuis {get_client_ip(request)}'
            )
            messages.success(request, 'Double authentification activée avec succès !')
            return redirect('dashboard')
        else:
            # 🔥 Log d'échec d'activation
            log_activity(
                user, ActivityLog.Action.MFA_ENABLED, request,
                description=f'Échec d\'activation 2FA (code invalide) pour {user.email} depuis {get_client_ip(request)}'
            )
            messages.error(request, 'Code invalide. Veuillez réessayer.')

    return render(request, 'setup_2fa.html', {
        'qr_code': qr_base64,
        'secret': secret
    })


# ════════════════════════════════════════════════════════
# VUE 3 — DÉSACTIVATION 2FA (avec logs)
# ════════════════════════════════════════════════════════

@login_required
@require_http_methods(["POST"])
def disable_2fa_view(request):
    """
    Désactiver la 2FA pour l'utilisateur connecté.
    Nécessite la confirmation du mot de passe.
    """
    user = request.user

    password = request.POST.get('password', '')
    if not user.check_password(password):
        # 🔥 Log de tentative de désactivation échouée
        log_activity(
            user, ActivityLog.Action.MFA_DISABLED, request,
            description=f'Tentative de désactivation 2FA échouée (mot de passe incorrect) pour {user.email} depuis {get_client_ip(request)}'
        )
        messages.error(request, 'Mot de passe incorrect.')
        return redirect('settings')

    user.mfa_enabled = False
    user.mfa_secret = None
    user.save(update_fields=['mfa_enabled', 'mfa_secret'])

    log_activity(
        user, ActivityLog.Action.MFA_DISABLED, request,
        description=f'Désactivation de la 2FA pour {user.email} depuis {get_client_ip(request)}'
    )
    messages.success(request, 'Double authentification désactivée avec succès.')
    return redirect('settings')


# ════════════════════════════════════════════════════════
# VUE 4 — DÉCONNEXION
# ════════════════════════════════════════════════════════

@require_http_methods(["GET", "POST"])
def logout_view(request):
    """
    Déconnexion sécurisée.
    - Log d'activité avant la déconnexion (user encore accessible)
    - Accepte GET et POST (bouton de formulaire ou lien)
    """
    if request.user.is_authenticated:
        log_activity(
            request.user, ActivityLog.Action.LOGOUT, request,
            description='Déconnexion manuelle'
        )
        logout(request)
    messages.success(request, 'Vous avez été déconnecté avec succès.')
    return redirect('login')


# ════════════════════════════════════════════════════════
# VUE 5 — MOT DE PASSE OUBLIÉ (étape 1 : email) avec logs
# ════════════════════════════════════════════════════════

@never_cache
@require_http_methods(["GET", "POST"])
def forgot_password_view(request):
    """
    Étape 1 : l'utilisateur saisit son email.
    """
    if request.method == 'POST':
        email = request.POST.get('email', '').strip().lower()

        if not email:
            messages.error(request, 'Veuillez saisir votre adresse email.')
            return render(request, 'forgot_password.html')

        try:
            user = User.objects.get(email=email)

            # Invalider les codes précédents
            PasswordResetCode.objects.filter(user=user, used=False).update(used=True)

            # Créer le nouveau code OTP
            code = generate_otp()
            reset = PasswordResetCode.objects.create(
                user=user,
                email=email,
                code=code,
            )

            # 🔥 Log de demande de réinitialisation
            log_activity(
                user, ActivityLog.Action.PASSWORD_RESET, request,
                description=f'Demande de réinitialisation du mot de passe pour {email} depuis {get_client_ip(request)}'
            )

            # ── En développement : console ───────────────────
            print(f'\n{"─"*50}')
            print(f'[DEV] OTP pour {email}')
            print(f'  Code  : {code}')
            print(f'  Token : {reset.token}')
            print(f'{"─"*50}\n')

        except User.DoesNotExist:
            # 🔥 Log de tentative sur email inexistant (détection de reconnaissance)
            log_activity(
                None, ActivityLog.Action.PASSWORD_RESET, request,
                description=f'Demande de réinitialisation sur email inexistant: {email} depuis {get_client_ip(request)}'
            )
            pass

        messages.success(
            request,
            f'Si un compte DocuSafe existe pour {email}, '
            f'un code de vérification vient d\'être envoyé.'
        )
        return redirect(f"{'/verifier-otp/'}?email={email}")

    return render(request, 'forgot_password.html')


# ════════════════════════════════════════════════════════
# VUE 6 — VÉRIFICATION OTP (étape 2) avec logs
# ════════════════════════════════════════════════════════

@never_cache
@require_http_methods(["GET", "POST"])
def verify_otp_view(request):
    """
    Étape 2 : l'utilisateur saisit le code OTP reçu.
    """
    email = request.GET.get('email', request.POST.get('email', '')).strip().lower()
    context = {'email': email}

    if request.method == 'POST':
        code = request.POST.get('code', '').strip()

        if not code or not email:
            messages.error(request, 'Code ou email manquant.')
            return render(request, 'verify_otp.html', context)

        try:
            reset = PasswordResetCode.objects.filter(
                email=email, code=code, used=False
            ).latest('created_at')

            if not reset.is_valid():
                # 🔥 Log d'échec de validation OTP (code expiré)
                log_activity(
                    reset.user, ActivityLog.Action.PASSWORD_RESET, request,
                    description=f'Échec de validation OTP (code expiré) pour {email} depuis {get_client_ip(request)}'
                )
                messages.error(
                    request,
                    'Ce code a expiré (5 minutes). '
                    'Veuillez faire une nouvelle demande.'
                )
                return render(request, 'verify_otp.html', context)

            # ✅ Code valide
            # 🔥 Log de validation OTP réussie
            log_activity(
                reset.user, ActivityLog.Action.PASSWORD_RESET, request,
                description=f'Validation OTP réussie pour {email} depuis {get_client_ip(request)}'
            )
            return redirect('reset_password', token=str(reset.token))

        except PasswordResetCode.DoesNotExist:
            # 🔥 Log de code incorrect
            log_activity(
                None, ActivityLog.Action.PASSWORD_RESET, request,
                description=f'Tentative de validation OTP avec code incorrect pour {email} depuis {get_client_ip(request)}'
            )
            messages.error(
                request,
                'Code incorrect. Vérifiez votre email ou demandez un nouveau code.'
            )

    return render(request, 'verify_otp.html', context)


# ════════════════════════════════════════════════════════
# VUE 7 — NOUVEAU MOT DE PASSE (étape 3) avec logs
# ════════════════════════════════════════════════════════

@never_cache
@require_http_methods(["GET", "POST"])
def reset_password_view(request, token):
    """
    Étape 3 : l'utilisateur définit son nouveau mot de passe.
    """
    reset = get_object_or_404(PasswordResetCode, token=token, used=False)

    if not reset.is_valid():
        # 🔥 Log de tentative avec token expiré
        log_activity(
            reset.user, ActivityLog.Action.PASSWORD_RESET, request,
            description=f'Tentative de réinitialisation avec token expiré pour {reset.email} depuis {get_client_ip(request)}'
        )
        messages.error(request, 'Ce lien de réinitialisation a expiré.')
        return redirect('forgot_password')

    context = {'token': token}

    if request.method == 'POST':
        password1 = request.POST.get('password1', '')
        password2 = request.POST.get('password2', '')

        # ── Validations ────────────────────────────────────────
        errors = []
        if not password1 or not password2:
            errors.append('Veuillez renseigner les deux champs.')
        elif password1 != password2:
            errors.append('Les mots de passe ne correspondent pas.')
        elif len(password1) < 8:
            errors.append('Le mot de passe doit contenir au moins 8 caractères.')

        if errors:
            for err in errors:
                messages.error(request, err)
            return render(request, 'reset_password.html', context)

        # ✅ Mise à jour du mot de passe
        user = reset.user
        user.set_password(password1)
        user.save(update_fields=['password'])

        reset.mark_used()

        log_activity(
            user, ActivityLog.Action.PASSWORD_RESET, request,
            description=f'Réinitialisation du mot de passe réussie pour {user.email} depuis {get_client_ip(request)}'
        )

        messages.success(
            request,
            'Mot de passe mis à jour avec succès. Vous pouvez maintenant vous connecter.'
        )
        return redirect('login')

    return render(request, 'reset_password.html', context)


# ════════════════════════════════════════════════════════
# VUE 8 — PAGE D'ATTENTE D'APPROBATION (access pending)
# ════════════════════════════════════════════════════════

@login_required
def access_pending_view(request):
    pending_requests = RemoteAccessRequest.objects.filter(
        user=request.user,
        status='pending'
    ).order_by('-requested_at')
    return render(request, 'access_pending.html', {'pending_requests': pending_requests})