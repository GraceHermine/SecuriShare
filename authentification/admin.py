from django.contrib import admin
from django.utils import timezone
from django.contrib import messages

# Register your models here.
# from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin
from django.utils.translation import gettext_lazy as _
from .models import (
    AllowedIPRange, Department, RemoteAccessRequest, User, PasswordResetCode, LoginAttempt, UserDepartment,
    # Document, DocumentShare, DocumentVersion,
    # ActivityLog, Notification, AccessRequest, SupportTicket
)


@admin.register(User)
class UserAdmin(BaseUserAdmin):
    list_display  = ('email', 'full_name', 'role', 'statut', 'mfa_enabled', 'created_at')
    list_filter   = ('role', 'statut', 'mfa_enabled', 'genre')
    search_fields = ('email', 'nom', 'prenom', 'numero')
    ordering      = ('-created_at',)

    fieldsets = (
        (_("Connexion"),       {'fields': ('email', 'password')}),
        (_("Identité"),        {'fields': ('nom', 'prenom', 'genre', 'datenaiss', 'photo')}),
        (_("Contact"),         {'fields': ('numero', 'adresse')}),
        (_("Rôle & statut"),   {'fields': ('role', 'statut', 'is_active', 'is_staff', 'is_superuser')}),
        (_("Sécurité MFA"),    {'fields': ('mfa_enabled', 'mfa_secret')}),
        (_("Permissions"),     {'fields': ('groups', 'user_permissions')}),
        (_("Dates"),           {'fields': ('last_login', 'created_at', 'last_updated_at')}),
    )
    add_fieldsets = (
        (None, {
            'classes': ('wide',),
            'fields': ('email', 'nom', 'prenom', 'password1', 'password2', 'role'),
        }),
    )
    readonly_fields = ('created_at', 'last_updated_at', 'last_login')


@admin.register(PasswordResetCode)
class PasswordResetCodeAdmin(admin.ModelAdmin):
    list_display  = ('email', 'code', 'used', 'created_at')
    list_filter   = ('used',)
    search_fields = ('email',)
    readonly_fields = ('token', 'created_at')


@admin.register(LoginAttempt)
class LoginAttemptAdmin(admin.ModelAdmin):
    list_display  = ('email', 'ip_address', 'success', 'created_at')
    list_filter   = ('success',)
    search_fields = ('email', 'ip_address')
    readonly_fields = ('created_at',)


@admin.register(Department)
class DepartmentAdmin(admin.ModelAdmin):
    list_display = ('name', 'code', 'head', 'created_at')
    search_fields = ('name', 'code')

@admin.register(UserDepartment)
class UserDepartmentAdmin(admin.ModelAdmin):
    list_display = ('user', 'department', 'role', 'joined_at')
    list_filter = ('department', 'role')

# =============================================================
# ADMIN pour AllowedIPRange
# =============================================================

@admin.register(AllowedIPRange)
class AllowedIPRangeAdmin(admin.ModelAdmin):
    list_display = ('ip_range', 'user_display', 'is_active', 'description', 'created_at')
    list_filter = ('is_active', 'user', 'created_at')
    search_fields = ('ip_range', 'description', 'user__email', 'user__nom', 'user__prenom')
    list_editable = ('is_active',)  # permet d'activer/désactiver directement depuis la liste
    raw_id_fields = ('user',)  # pour éviter les menus déroulants trop longs
    fields = ('user', 'ip_range', 'is_active', 'description')
    readonly_fields = ('created_at',)

    def user_display(self, obj):
        if obj.user:
            return obj.user.full_name or obj.user.email
        return "🌍 Global"
    user_display.short_description = "Utilisateur / Global"
    user_display.admin_order_field = 'user'

    # Pour faciliter l'ajout de plages globales (user=None)
    def get_form(self, request, obj=None, **kwargs):
        form = super().get_form(request, obj, **kwargs)
        if not obj:  # nouvelle création
            form.base_fields['user'].required = False
        return form

    # Action pour désactiver toutes les plages sélectionnées
    actions = ['deactivate_selected', 'activate_selected']

    def deactivate_selected(self, request, queryset):
        updated = queryset.update(is_active=False)
        self.message_user(request, f"{updated} plages IP désactivées.", messages.SUCCESS)
    deactivate_selected.short_description = "Désactiver les plages sélectionnées"

    def activate_selected(self, request, queryset):
        updated = queryset.update(is_active=True)
        self.message_user(request, f"{updated} plages IP activées.", messages.SUCCESS)
    activate_selected.short_description = "Activer les plages sélectionnées"


# =============================================================
# ADMIN pour RemoteAccessRequest
# =============================================================

@admin.register(RemoteAccessRequest)
class RemoteAccessRequestAdmin(admin.ModelAdmin):
    list_display = ('user', 'ip_address', 'status_colored', 'requested_at', 'reviewed_by', 'reviewed_at')
    list_filter = ('status', 'requested_at', 'reviewed_at')
    search_fields = ('user__email', 'user__nom', 'user__prenom', 'ip_address', 'user_agent')
    readonly_fields = ('requested_at', 'user_agent')
    raw_id_fields = ('user', 'reviewed_by')

    fieldsets = (
        ("Demande", {
            'fields': ('user', 'ip_address', 'user_agent', 'location')
        }),
        ("Traitement", {
            'fields': ('status', 'reviewed_by', 'reviewed_at')
        }),
        ("Dates", {
            'fields': ('requested_at', 'expires_at'),
            'classes': ('collapse',)
        })
    )

    def status_colored(self, obj):
        colors = {
            'pending': 'orange',
            'approved': 'green',
            'rejected': 'red'
        }
        color = colors.get(obj.status, 'black')
        return f'<span style="color:{color};font-weight:bold;">{obj.get_status_display()}</span>'
    status_colored.short_description = "Statut"
    status_colored.allow_tags = True

    # Actions personnalisées pour approuver/rejeter en masse
    actions = ['approve_requests', 'reject_requests']

    def approve_requests(self, request, queryset):
        count = 0
        for req in queryset.filter(status='pending'):
            req.status = 'approved'
            req.reviewed_by = request.user
            req.reviewed_at = timezone.now()
            req.save()

            # Ajouter automatiquement l'IP à AllowedIPRange pour l'utilisateur
            AllowedIPRange.objects.get_or_create(
                user=req.user,
                ip_range=req.ip_address,
                defaults={
                    'is_active': True,
                    'description': f"Approuvé par {request.user.email} le {timezone.now()}"
                }
            )
            count += 1
        self.message_user(request, f"{count} demande(s) approuvée(s) et IP ajoutée(s) aux autorisations.", messages.SUCCESS)
    approve_requests.short_description = "Approuver les demandes sélectionnées"

    def reject_requests(self, request, queryset):
        count = queryset.filter(status='pending').update(
            status='rejected',
            reviewed_by=request.user,
            reviewed_at=timezone.now()
        )
        self.message_user(request, f"{count} demande(s) rejetée(s).", messages.WARNING)
    reject_requests.short_description = "Rejeter les demandes sélectionnées"

    # Pour les demandes en attente, on peut ajouter des boutons personnalisés dans la vue de détail
    def get_actions(self, request):
        actions = super().get_actions(request)
        if 'delete_selected' in actions:
            del actions['delete_selected']  # on évite de supprimer des demandes par erreur
        return actions

    # Personnalisation de la page de changement pour afficher un message si la demande est traitée
    def change_view(self, request, object_id, form_url='', extra_context=None):
        extra_context = extra_context or {}
        try:
            obj = self.get_object(request, object_id)
            if obj and obj.status == 'pending':
                extra_context['pending_message'] = "⚠️ Cette demande est encore en attente. Vous pouvez l'approuver ou la rejeter ci-dessous."
        except:
            pass
        return super().change_view(request, object_id, form_url, extra_context=extra_context)

# @admin.register(Document)
# class DocumentAdmin(admin.ModelAdmin):
#     list_display  = ('title', 'owner', 'category', 'status', 'is_shared', 'created_at')
#     list_filter   = ('category', 'status', 'is_shared')
#     search_fields = ('title', 'owner__email', 'owner__nom')
#     readonly_fields = ('id', 'created_at', 'updated_at')


# @admin.register(DocumentShare)
# class DocumentShareAdmin(admin.ModelAdmin):
#     list_display  = ('document', 'shared_by', 'shared_with', 'permission', 'is_active', 'expires_at')
#     list_filter   = ('permission', 'is_active')
#     readonly_fields = ('token', 'created_at')


# @admin.register(DocumentVersion)
# class DocumentVersionAdmin(admin.ModelAdmin):
#     list_display  = ('document', 'version_number', 'uploaded_by', 'file_size', 'created_at')
#     readonly_fields = ('created_at',)


# @admin.register(ActivityLog)
# class ActivityLogAdmin(admin.ModelAdmin):
#     list_display  = ('user', 'action', 'document', 'ip_address', 'created_at')
#     list_filter   = ('action',)
#     search_fields = ('user__email',)
#     readonly_fields = ('created_at',)


# @admin.register(Notification)
# class NotificationAdmin(admin.ModelAdmin):
#     list_display  = ('user', 'title', 'type', 'is_read', 'created_at')
#     list_filter   = ('type', 'is_read')


# @admin.register(AccessRequest)
# class AccessRequestAdmin(admin.ModelAdmin):
#     list_display  = ('requester', 'document', 'status', 'reviewed_by', 'created_at')
#     list_filter   = ('status',)


# @admin.register(SupportTicket)
# class SupportTicketAdmin(admin.ModelAdmin):
#     list_display  = ('subject', 'user', 'priority', 'status', 'created_at')
#     list_filter   = ('priority', 'status')
#     search_fields = ('subject', 'user__email')