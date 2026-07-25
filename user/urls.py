from django.urls import path
from . import views


urlpatterns = [
  # Dans urls.py du dossier principal ou de l'application
    # ── Espace utilisateur ────────────────────────────────
    path('dashboard/', views.dashboard_view, name='dashboard'),
    path('files/', views.files_view, name='files'),
    path('settings/', views.settings_view, name='settings'),

    path('admin/approve-requests/', views.admin_approve_requests, name='admin_approve_requests'),
    path('notifications/', views.notifications_view, name='notifications'),
    path('api/notifications/', views.get_notifications_api, name='api_notifications'),
    path('api/notification/read/', views.mark_notification_read, name='api_notification_read'),

    # Gestion des utilisateurs (admin)
    path('adm/users/', views.users_list, name='users_list'),
    path('adm/users/create/', views.user_create, name='user_create'),
    path('adm/users/<int:user_id>/', views.user_detail, name='user_detail'),
    path('adm/users/<int:user_id>/block/', views.user_block, name='user_block'),
    path('adm/users/<int:user_id>/delete/', views.user_delete, name='user_delete'),
    path('adm/departments/create/', views.create_department_ajax, name='create_department_ajax'),

    # ── Endpoints avec SLUG  ───────────────────
    path('api/upload/', views.upload_document, name='api_upload'),
    path('api/download/<slug:slug>/', views.download_document, name='api_download'),
    path('api/delete/<slug:slug>/', views.delete_document, name='api_delete'),
    path('api/documents/', views.list_documents_api, name='api_documents'),
    path('api/share/<slug:slug>/', views.share_document, name='api_share'),
    path('api/stats/', views.dashboard_stats, name='api_stats'),
    
    # ── Liens de partage   ───────────────────────────
    path('share/<uuid:token>/', views.shared_document_view, name='shared_document'),
    path('share/<uuid:token>/download/', views.download_shared_file, name='shared_download'),
    path('audit/', views.audit_dashboard, name='audit_dashboard'),
    path('audit/log/<int:log_id>/', views.audit_log_detail, name='audit_log_detail'),
    path('audit/api/logs/', views.audit_log_api, name='audit_log_api'),
    path('audit/export/', views.audit_export_csv, name='audit_export_csv'),
    path('export-audit/', views.audit_dashboard, name='export_audit'),
    path('export-audit/csv/', views.audit_export_csv, name='export_audit_logs'),
    path('create/', views.create_document_view, name='create_document'),
    path('permissions/<slug:slug>/', views.update_document_permissions, name='update_permissions'),
    path('view/<slug:slug>/', views.view_document, name='view_document'),
    path('view/<slug:slug>/update/', views.update_document, name='update_document'),
    path('view/<slug:slug>/upload-version/', views.upload_new_version, name='upload_version'),
    path('view/<slug:slug>/delete-version/<int:version_id>/', views.delete_version, name='delete_version'),
     path('versions/restore/<int:version_id>/', views.restore_version, name='restore_version'),
     path('preview/<slug:slug>/', views.preview_document, name='preview_document'),
]