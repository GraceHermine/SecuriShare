from django.db import models
import uuid
import hashlib
from django.db import models
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from django.utils.text import slugify
from authentification.models import User, Department
 
# Create your models here.
# =============================================================
# DOCUMENT
# =============================================================
class Document(models.Model):
    """Document sécurisé - La source de vérité métier"""
    
    class Status(models.TextChoices):
        ENCRYPTED = "encrypted", _("Chiffré")
        PENDING   = "pending",   _("En attente de chiffrement")
        REVOKED   = "revoked",   _("Révoqué (accès bloqué)")
    
    class Category(models.TextChoices):
        CONTRACT  = "contract", _("Contrat")
        LEGAL     = "legal", _("Juridique")
        FINANCIAL = "financial", _("Financier")
        HR        = "hr", _("RH")
        TECHNICAL = "technical", _("Technique")
        OTHER     = "other", _("Autre")

    # ── Identité du document ──────────────────────────────────
    id          = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner       = models.ForeignKey(
        User, on_delete=models.CASCADE,
        related_name="owned_documents",
        verbose_name=_("Propriétaire")
    )
    slug        = models.SlugField(max_length=255, unique=True, blank=True, null=True)
    title       = models.CharField(max_length=500, verbose_name=_("Titre"))
    description = models.TextField(null=True, blank=True, verbose_name=_("Description"))
    category    = models.CharField(max_length=20, choices=Category.choices, default=Category.OTHER)
    status      = models.CharField(max_length=20, choices=Status.choices, default=Status.ENCRYPTED)

    # ── Fichier physique (sur le disque/S3) ──────────────────
    file        = models.FileField(upload_to='documents/%Y/%m/', verbose_name=_("Fichier chiffré"))
    file_size   = models.PositiveBigIntegerField(default=0, verbose_name=_("Taille (octets)"))
    file_type   = models.CharField(max_length=500, null=True, blank=True, verbose_name=_("Type MIME original"))
    
    # 🔐 NOUVEAU : Hash SHA-256 calculé AVANT chiffrement pour vérifier l'intégrité
    file_hash   = models.CharField(max_length=64, blank=True, verbose_name=_("Hash SHA-256 (pré-chiffrement)"))

    # ── Timestamps ────────────────────────────────────────────
    created_at  = models.DateTimeField(auto_now_add=True)
    updated_at  = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Document")
        verbose_name_plural = _("Documents")
        ordering = ['-created_at']
        permissions = [
            ("can_decrypt_document", "Peut déchiffrer le contenu du document"),
        ]

    def __str__(self):
        return f"{self.title} ({self.owner.full_name})"

    def save(self, *args, **kwargs):
        if not self.slug:
            base_slug = slugify(self.title)
            slug = base_slug
            counter = 1
            while Document.objects.filter(slug=slug).exists():
                slug = f"{base_slug}-{counter}"
                counter += 1
            self.slug = slug
        super().save(*args, **kwargs)

    # ── Méthode utilitaire pour vérifier si un utilisateur a un droit ──
    def user_has_access(self, user, action='view'):
        """
        Point d'entrée unique pour les permissions (Zero Trust).
        Interroge la table DocumentAccessPolicy.
        """
        if not user or not user.is_authenticated:
            return False
        # Les super admins Django voient tout (metadata), mais pas le déchiffrement
        # sauf s'ils ont la permission explicite.
        if user.is_superuser:
            return True  # ils voient la liste, mais le déchiffrement est bloqué plus tard
        
        now = timezone.now()
        # Vérifie les politiques actives
        policies = self.access_policies.filter(is_active=True).filter(
            models.Q(expires_at__isnull=True) | models.Q(expires_at__gt=now)
        )
        
        for policy in policies:
            # 1. Accès Global
            if policy.is_global:
                return True
            # 2. Accès par Département (si l'utilisateur est dans ce département)
            if policy.target_department and user.departments.filter(department=policy.target_department).exists():
                return True
            # 3. Accès Individuel
            if policy.target_user == user:
                return True
            # 4. Accès via Token (pour les liens) - on vérifie plus tard dans la vue
            # Le token est géré séparément dans la vue avec une méthode dédiée.
        return False
 
 
# =============================================================
# VERSION DE DOCUMENT
# =============================================================
class DocumentVersion(models.Model):
    document = models.ForeignKey(Document, on_delete=models.CASCADE, related_name="versions")
    version_number = models.PositiveIntegerField()
    file = models.FileField(upload_to='documents/versions/%Y/%m/')
    file_size = models.PositiveBigIntegerField(default=0)
    file_hash = models.CharField(max_length=64, blank=True, null=True, verbose_name=_("Hash SHA-256"))
    uploaded_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, related_name="document_versions")
    note = models.TextField(null=True, blank=True, verbose_name=_("Note de version"))
    changes_summary = models.TextField(null=True, blank=True, verbose_name=_("Résumé des changements"))
    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        verbose_name = _("Version de document")
        verbose_name_plural = _("Versions de document")
        ordering = ['-version_number']
        unique_together = ('document', 'version_number')
    
    def __str__(self):
        return f"{self.document.title} — v{self.version_number}"


# Ajoutez une méthode dans Document


 
# =============================================================
# JOURNAL D'ACTIVITÉ
# =============================================================
class ActivityLog(models.Model):
    """
    Trace toutes les actions importantes effectuées sur le système.
    """
 
    class Action(models.TextChoices):
        LOGIN         = "login",          _("Connexion")
        LOGOUT        = "logout",         _("Déconnexion")
        UPLOAD        = "upload",         _("Upload document")
        DOWNLOAD      = "download",       _("Téléchargement")
        SHARE         = "share",          _("Partage")
        DELETE        = "delete",         _("Suppression")
        VIEW          = "view",           _("Consultation")
        EDIT          = "edit",           _("Modification")
        PASSWORD_RESET = "password_reset", _("Réinitialisation MDP")
        MFA_ENABLED   = "mfa_enabled",    _("MFA activé")
        MFA_DISABLED  = "mfa_disabled",   _("MFA désactivé")
 
    user       = models.ForeignKey(
        User, on_delete=models.SET_NULL,
        null=True, blank=True,
        related_name="activity_logs",
        verbose_name=_("Utilisateur")
    )
    action     = models.CharField(max_length=30, choices=Action.choices, verbose_name=_("Action"))
    description = models.TextField(null=True, blank=True, verbose_name=_("Détail"))
    document   = models.ForeignKey(
        Document, on_delete=models.SET_NULL,
        null=True, blank=True,
        related_name="activity_logs",
        verbose_name=_("Document concerné")
    )
    user_agent = models.TextField(null=True, blank=True, default=None)  # ajouter cette ligne
    ip_address = models.GenericIPAddressField(null=True, blank=True, verbose_name=_("IP"))
    created_at = models.DateTimeField(auto_now_add=True, verbose_name=_("Date"))
 
    class Meta:
        verbose_name = _("Journal d'activité")
        verbose_name_plural = _("Journal d'activité")
        ordering = ['-created_at']
 
    def __str__(self):
        user_str = str(self.user) if self.user else "Anonyme"
        return f"{user_str} — {self.get_action_display()} — {self.created_at:%d/%m/%Y %H:%M}"
 
 
# =============================================================
# NOTIFICATION
# =============================================================
class Notification(models.Model):
 
    class Type(models.TextChoices):
        INFO    = "info",    _("Information")
        SUCCESS = "success", _("Succès")
        WARNING = "warning", _("Avertissement")
        DANGER  = "danger",  _("Alerte")
 
    user       = models.ForeignKey(
        User, on_delete=models.CASCADE,
        related_name="notifications",
        verbose_name=_("Destinataire")
    )
    title      = models.CharField(max_length=255, verbose_name=_("Titre"))
    message    = models.TextField(verbose_name=_("Message"))
    type       = models.CharField(
        max_length=10, choices=Type.choices,
        default=Type.INFO, verbose_name=_("Type")
    )
    is_read    = models.BooleanField(default=False, verbose_name=_("Lu"))
    created_at = models.DateTimeField(auto_now_add=True, verbose_name=_("Envoyé le"))
 
    class Meta:
        verbose_name = _("Notification")
        verbose_name_plural = _("Notifications")
        ordering = ['-created_at']
 
    def __str__(self):
        return f"[{self.get_type_display()}] {self.title} → {self.user}"
 
 
# =============================================================
# DEMANDE D'ACCÈS
# =============================================================
class AccessRequest(models.Model):
 
    class Status(models.TextChoices):
        PENDING  = "pending",  _("En attente")
        APPROVED = "approved", _("Approuvée")
        REJECTED = "rejected", _("Rejetée")
 
    requester  = models.ForeignKey(
        User, on_delete=models.CASCADE,
        related_name="access_requests_sent",
        verbose_name=_("Demandeur")
    )
    document   = models.ForeignKey(
        Document, on_delete=models.CASCADE,
        related_name="access_requests",
        verbose_name=_("Document")
    )
    message    = models.TextField(null=True, blank=True, verbose_name=_("Message"))
    status     = models.CharField(
        max_length=10, choices=Status.choices,
        default=Status.PENDING, verbose_name=_("Statut")
    )
    reviewed_by = models.ForeignKey(
        User, on_delete=models.SET_NULL,
        null=True, blank=True,
        related_name="access_requests_reviewed",
        verbose_name=_("Traité par")
    )
    reviewed_at = models.DateTimeField(null=True, blank=True, verbose_name=_("Traité le"))
    created_at  = models.DateTimeField(auto_now_add=True, verbose_name=_("Créé le"))
 
    class Meta:
        verbose_name = _("Demande d'accès")
        verbose_name_plural = _("Demandes d'accès")
        ordering = ['-created_at']
 
    def __str__(self):
        return f"{self.requester} → {self.document.title} [{self.get_status_display()}]"
 
 
# =============================================================
# TICKET SUPPORT
# =============================================================
class SupportTicket(models.Model):
 
    class Priority(models.TextChoices):
        LOW    = "low",    _("Faible")
        MEDIUM = "medium", _("Normale")
        HIGH   = "high",   _("Haute")
        URGENT = "urgent", _("Urgente")
 
    class Status(models.TextChoices):
        OPEN        = "open",        _("Ouvert")
        IN_PROGRESS = "in_progress", _("En cours")
        RESOLVED    = "resolved",    _("Résolu")
        CLOSED      = "closed",      _("Fermé")
 
    user       = models.ForeignKey(
        User, on_delete=models.CASCADE,
        related_name="support_tickets",
        verbose_name=_("Utilisateur")
    )
    subject    = models.CharField(max_length=255, verbose_name=_("Sujet"))
    message    = models.TextField(verbose_name=_("Message"))
    priority   = models.CharField(
        max_length=10, choices=Priority.choices,
        default=Priority.MEDIUM, verbose_name=_("Priorité")
    )
    status     = models.CharField(
        max_length=15, choices=Status.choices,
        default=Status.OPEN, verbose_name=_("Statut")
    )
    created_at = models.DateTimeField(auto_now_add=True, verbose_name=_("Créé le"))
    updated_at = models.DateTimeField(auto_now=True, verbose_name=_("Mis à jour le"))
 
    class Meta:
        verbose_name = _("Ticket support")
        verbose_name_plural = _("Tickets support")
        ordering = ['-created_at']
 
    def __str__(self):
        return f"[{self.get_priority_display()}] {self.subject} — {self.user}"


# =============================================================
# PERMISSION DE DOCUMENT (corrigée)
# =============================================================
# documents/models.py (suite)

class DocumentAccessPolicy(models.Model):
    """
    Politique d'accès unique.
    Gère le Global, les Départements, les Utilisateurs et les Liens Temporaires.
    """
    
    document = models.ForeignKey(
        Document, on_delete=models.CASCADE,
        related_name="access_policies",
        verbose_name=_("Document")
    )
    created_by = models.ForeignKey(
        User, on_delete=models.CASCADE,
        related_name="created_access_policies",
        verbose_name=_("Créé par")
    )

    # ── Cibles d'accès (au moins une doit être remplie) ──
    is_global = models.BooleanField(
        default=False, 
        verbose_name=_("Accès global (toute la structure)")
    )
    target_department = models.ForeignKey(
        Department, on_delete=models.CASCADE,
        null=True, blank=True,
        related_name="document_policies",
        verbose_name=_("Département cible")
    )
    target_user = models.ForeignKey(
        User, on_delete=models.CASCADE,
        null=True, blank=True,
        related_name="individual_document_policies",
        verbose_name=_("Utilisateur cible")
    )

    # ── Droits accordés ──
    can_view = models.BooleanField(default=True, verbose_name=_("Peut visualiser"))
    can_download = models.BooleanField(default=False, verbose_name=_("Peut télécharger en local"))
    can_edit = models.BooleanField(default=False, verbose_name=_("Peut modifier (upload version)"))
    
    # ── Partage par lien (optionnel) ──
    share_token = models.UUIDField(
        default=uuid.uuid4, editable=False, unique=True,
        null=True, blank=True,
        verbose_name=_("Token pour lien externe")
    )
    expires_at = models.DateTimeField(
        null=True, blank=True,
        verbose_name=_("Date d'expiration du lien")
    )
    
    # ── État ──
    is_active = models.BooleanField(default=True, verbose_name=_("Politique active"))
    
    # ── Timestamps ──
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Politique d'accès")
        verbose_name_plural = _("Politiques d'accès")
        ordering = ['-created_at']
        # Empêcher les doublons de politiques pour un même triplet (doc, user, dept)
        unique_together = [
            ('document', 'target_user'),
            ('document', 'target_department'),
        ]

    def __str__(self):
        if self.is_global:
            target = "Toute la structure"
        elif self.target_user:
            target = str(self.target_user)
        elif self.target_department:
            target = str(self.target_department)
        else:
            target = f"Lien: {self.share_token}"
        return f"{self.document.title} → {target} ({'Actif' if self.is_active else 'Inactif'})"

    def is_expired(self):
        if not self.expires_at:
            return False
        return timezone.now() > self.expires_at


# =============================================================
# CLÉ DE CHIFFREMENT DE DOCUMENT
# =============================================================
# documents/models.py (suite)

class DocumentCryptoMeta(models.Model):
    """
    🔐 Métadonnées de chiffrement.
    Ne stocke JAMAIS la clé en clair. Stocke la clé chiffrée (Wrapped DEK).
    """
    document = models.OneToOneField(
        Document, on_delete=models.CASCADE,
        related_name="crypto_meta",
        verbose_name=_("Document lié")
    )
    
    # La Data Encryption Key (DEK) est chiffrée par une Master Key (dans settings)
    # C'est un texte base64.
    wrapped_dek = models.TextField(verbose_name=_("Clé de données chiffrée (Wrapped DEK)"))
    
    # Vecteur d'initialisation (GCM nécessite 12 octets, base64)
    iv = models.TextField(verbose_name=_("Vecteur d'initialisation (IV)"))
    
    # Tag d'authentification (GCM) - pour vérifier l'intégrité du chiffrement
    auth_tag = models.TextField(verbose_name=_("Tag d'authentification"))
    
    # Identifiant de la Master Key utilisée (pour la rotation future)
    master_key_id = models.CharField(
        max_length=50, default="v1", 
        verbose_name=_("ID de la clé maître")
    )
    
    algorithm = models.CharField(
        max_length=50, default="AES-256-GCM", 
        verbose_name=_("Algorithme")
    )
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Métadonnées de chiffrement")
        verbose_name_plural = _("Métadonnées de chiffrement")

    def __str__(self):
        return f"CryptoMeta for {self.document.title}"