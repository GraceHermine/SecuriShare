from django.contrib import admin
from .models import (
    Document, DocumentAccessPolicy, DocumentVersion,
    DocumentCryptoMeta, ActivityLog, Notification,
    AccessRequest, SupportTicket
)

# ── Document ──────────────────────────────────────────────
@admin.register(Document)
class DocumentAdmin(admin.ModelAdmin):
    list_display = ('title', 'owner', 'status', 'category', 'created_at')  # is_shared supprimé
    list_filter = ('status', 'category', 'created_at')                      # is_shared supprimé
    search_fields = ('title', 'slug', 'owner__email')
    readonly_fields = ('slug', 'file_size', 'file_hash', 'created_at', 'updated_at')
    raw_id_fields = ('owner',)
    fieldsets = (
        (None, {
            'fields': ('title', 'description', 'owner', 'slug')
        }),
        ('Fichier', {
            'fields': ('file', 'file_size', 'file_type', 'file_hash')
        }),
        ('Classification', {
            'fields': ('category', 'status')
        }),
        ('Métadonnées', {
            'fields': ('created_at', 'updated_at'),
            'classes': ('collapse',)
        })
    )

# ── DocumentAccessPolicy (remplace DocumentShare et DocumentPermission) ──
@admin.register(DocumentAccessPolicy)
class DocumentAccessPolicyAdmin(admin.ModelAdmin):
    list_display = (
        'document',
        'access_type',
        'target_display',
        'created_by',
        'can_view',
        'can_download',
        'can_edit',
        'is_active',
        'expires_at'
    )
    list_filter = (
        'is_active',
        'can_view',
        'can_download',
        'can_edit',
        'is_global',
    )
    search_fields = (
        'document__title',
        'document__slug',
        'created_by__email',
        'target_user__email',
        'target_department__name',
        'share_token'
    )
    readonly_fields = ('share_token', 'created_at', 'updated_at')
    raw_id_fields = ('document', 'created_by', 'target_user', 'target_department')
    fieldsets = (
        (None, {
            'fields': ('document', 'created_by')
        }),
        ('Cible de diffusion', {
            'fields': ('is_global', 'target_department', 'target_user')
        }),
        ('Permissions', {
            'fields': ('can_view', 'can_download', 'can_edit')
        }),
        ('Lien public', {
            'fields': ('share_token',)
        }),
        ('État', {
            'fields': ('is_active', 'expires_at')
        }),
        ('Horodatage', {
            'fields': ('created_at', 'updated_at'),
            'classes': ('collapse',)
        })
    )

    def access_type(self, obj):
        if obj.is_global:
            return "🌍 Global"
        if obj.share_token:
            return "🔗 Lien"
        if obj.target_user:
            return "👤 Utilisateur"
        if obj.target_department:
            return "🏢 Département"
        return "❓ Inconnu"
    access_type.short_description = "Type"

    def target_display(self, obj):
        if obj.is_global:
            return "Toute la structure"
        if obj.target_user:
            return obj.target_user.full_name or obj.target_user.email
        if obj.target_department:
            return obj.target_department.name
        if obj.share_token:
            return f"Token: {obj.share_token[:8]}..."
        return "-"
    target_display.short_description = "Cible"

# ── DocumentVersion ──────────────────────────────────────
@admin.register(DocumentVersion)
class DocumentVersionAdmin(admin.ModelAdmin):
    list_display = ('document', 'version_number', 'uploaded_by', 'created_at')
    list_filter = ('created_at',)
    raw_id_fields = ('document', 'uploaded_by')
    readonly_fields = ('version_number', 'file_size', 'file_hash', 'created_at')

# ── DocumentCryptoMeta ────────────────────────────────────
@admin.register(DocumentCryptoMeta)
class DocumentCryptoMetaAdmin(admin.ModelAdmin):
    list_display = ('document', 'algorithm', 'master_key_id', 'created_at')
    readonly_fields = ('created_at', 'updated_at')
    raw_id_fields = ('document',)

# ── ActivityLog ──────────────────────────────────────────
@admin.register(ActivityLog)
class ActivityLogAdmin(admin.ModelAdmin):
    list_display = ('user', 'action', 'document', 'ip_address', 'created_at')
    list_filter = ('action', 'created_at')
    search_fields = ('user__email', 'description', 'ip_address')
    readonly_fields = ('created_at',)
    raw_id_fields = ('user', 'document')

# ── Notification ──────────────────────────────────────────
@admin.register(Notification)
class NotificationAdmin(admin.ModelAdmin):
    list_display = ('user', 'title', 'type', 'is_read', 'created_at')
    list_filter = ('type', 'is_read', 'created_at')
    search_fields = ('user__email', 'title', 'message')
    raw_id_fields = ('user',)

# ── AccessRequest ─────────────────────────────────────────
@admin.register(AccessRequest)
class AccessRequestAdmin(admin.ModelAdmin):
    list_display = ('requester', 'document', 'status', 'created_at')
    list_filter = ('status', 'created_at')
    raw_id_fields = ('requester', 'document', 'reviewed_by')

# ── SupportTicket ─────────────────────────────────────────
@admin.register(SupportTicket)
class SupportTicketAdmin(admin.ModelAdmin):
    list_display = ('user', 'subject', 'priority', 'status', 'created_at')
    list_filter = ('priority', 'status', 'created_at')
    search_fields = ('subject', 'message', 'user__email')

