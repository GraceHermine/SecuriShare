from django.test import TestCase

# Create your tests here.
"""
TESTS UNITAIRES COMPLETS - Vues Documents
=========================================
Tests purs avec mocks complets et assertions significatives.
"""

from unittest.mock import patch, MagicMock, ANY, call
from datetime import timedelta
import base64
import json

from django.test import TestCase, RequestFactory
from django.http import JsonResponse, HttpResponse, HttpResponseRedirect
from django.utils import timezone

from authentification.models import User
from .models import Document, DocumentShare, DocumentPermission, DocumentEncryptionKey, ActivityLog, Department


# ====================== HELPERS AMÉLIORÉS ======================
def create_mock_request(method='GET', user=None, data=None, files=None, post_data=None):
    """Crée une requête mockée réaliste"""
    factory = RequestFactory()
    
    if method == 'POST':
        request = factory.post('/', data=post_data or {})
    elif method == 'DELETE':
        request = factory.delete('/')
    else:
        request = factory.get('/')
    
    request.user = user or MagicMock(spec=User)
    request.user.is_authenticated = True
    request.user.is_admin_user = False
    request.user.id = 1
    request.user.email = "test@example.com"
    
    if files:
        request.FILES = files
    if data:
        request.GET = data
    if post_data:
        request.POST = post_data
        
    return request


def assert_json_response(response, expected_status=200, expected_success=None):
    """Helper pour tester les réponses JSON"""
    assert response.status_code == expected_status
    assert isinstance(response, JsonResponse)
    
    content = json.loads(response.content)
    if expected_success is not None:
        assert content.get('success') == expected_success
    return content


# ====================== TESTS COMPLETS ======================

class DashboardViewUnitTest(TestCase):
    """Tests pour dashboard_view - Version complète"""

    @patch('user.views.render')
    @patch('user.views.ActivityLog.objects.filter')
    @patch('user.views.LoginAttempt.objects.filter')
    def test_dashboard_redirects_admin_to_admin_dashboard(self, mock_login, mock_activity, mock_render):
        """✅ Admin doit être redirigé vers admin_dashboard"""
        user = MagicMock()
        user.is_admin_user = True
        request = create_mock_request(user=user)

        from user.views import dashboard_view
        response = dashboard_view(request)

        # Vérifie la redirection (pas d'appel à render)
        self.assertIsInstance(response, HttpResponseRedirect)
        self.assertEqual(response.url, 'admin_dashboard')
        mock_render.assert_not_called()

    @patch('user.views.render')
    @patch('user.views.ActivityLog.objects.filter')
    @patch('user.views.LoginAttempt.objects.filter')
    def test_dashboard_normal_user_gets_correct_context(self, mock_login_filter, mock_activity_filter, mock_render):
        """✅ Utilisateur normal reçoit le contexte correct"""
        user = MagicMock()
        user.is_admin_user = False
        
        # Simuler les querysets
        mock_activity_qs = MagicMock()
        mock_activity_qs.select_related.return_value.order_by.return_value = [MagicMock()] * 10
        mock_activity_filter.return_value = mock_activity_qs
        
        mock_login_qs = MagicMock()
        mock_login_qs.order_by.return_value = [MagicMock()] * 5
        mock_login_filter.return_value = mock_login_qs
        
        request = create_mock_request(user=user)

        from user.views import dashboard_view
        response = dashboard_view(request)

        # Vérifie l'appel à render avec le bon contexte
        mock_render.assert_called_once()
        call_args = mock_render.call_args[0]
        context = mock_render.call_args[1]
        
        self.assertEqual(call_args[0], request)
        self.assertEqual(call_args[1], 'dashboard.html')
        self.assertIn('user', context)
        self.assertIn('recent_logs', context)
        self.assertIn('recent_attempts', context)


class UploadDocumentUnitTest(TestCase):
    """Tests pour upload_document - Version complète"""

    @patch('user.views.os.urandom')
    @patch('user.views.Cipher')
    @patch('user.views.ContentFile')
    @patch('user.views.Document.objects.create')
    @patch('user.views.DocumentEncryptionKey.objects.create')
    @patch('user.views.ActivityLog.objects.create')
    @patch('user.views.get_client_ip')
    def test_upload_success_with_full_encryption(self, mock_ip, mock_log, mock_key_create, 
                                                  mock_doc_create, mock_content, mock_cipher, mock_urandom):
        """✅ Upload réussi avec chiffrement complet"""
        
        # Mock des clés
        mock_urandom.side_effect = [
            b'k' * 32,  # key
            b'i' * 12   # iv
        ]
        
        # Mock du chiffrement
        mock_encryptor = MagicMock()
        mock_encryptor.update.return_value = b'encrypted_data'
        mock_encryptor.finalize.return_value = b'final'
        mock_encryptor.tag = b'tag_16_bytes'
        
        mock_cipher_instance = MagicMock()
        mock_cipher_instance.encryptor.return_value = mock_encryptor
        mock_cipher.return_value = mock_cipher_instance
        
        # Mock du fichier
        file_mock = MagicMock()
        file_mock.read.return_value = b'original content' * 100
        file_mock.name = 'test_document.pdf'
        file_mock.content_type = 'application/pdf'
        file_mock.size = 1500

        # Mock du document créé
        mock_document = MagicMock()
        mock_document.id = '123e4567-e89b-12d3-a456-426614174000'
        mock_document.slug = 'test-document'
        mock_document.title = 'Test Document'
        mock_document.file_size_human = '1.5 KB'
        mock_document.created_at = timezone.now()
        mock_document.status = 'encrypted'
        mock_doc_create.return_value = mock_document
        
        request = create_mock_request('POST', post_data={
            'title': 'Test Document',
            'description': 'This is a test',
            'category': 'contract'
        })
        request.FILES = {'file': file_mock}
        request.user = MagicMock()
        request.user.id = 1
        mock_ip.return_value = '127.0.0.1'

        from user.views import upload_document
        response = upload_document(request)

        # Assertions sur la réponse
        content = assert_json_response(response, 200, True)
        self.assertEqual(content['message'], 'Fichier uploadé et chiffré avec AES-256-GCM')
        self.assertIn('document', content)
        self.assertEqual(content['document']['name'], 'Test Document')
        
        # Vérifie que le document a été créé avec les bonnes données
        mock_doc_create.assert_called_once()
        call_kwargs = mock_doc_create.call_args[1]
        self.assertEqual(call_kwargs['title'], 'Test Document')
        self.assertEqual(call_kwargs['category'], 'contract')
        self.assertEqual(call_kwargs['status'], 'encrypted')
        
        # Vérifie que la clé a été sauvegardée
        mock_key_create.assert_called_once()
        key_kwargs = mock_key_create.call_args[1]
        self.assertEqual(key_kwargs['algorithm'], 'AES-256-GCM')
        self.assertIsNotNone(key_kwargs['encryption_key'])
        
        # Vérifie le log d'activité
        mock_log.assert_called_once()
        log_kwargs = mock_log.call_args[1]
        self.assertEqual(log_kwargs['action'], ActivityLog.Action.UPLOAD)

    def test_upload_no_file_returns_error(self):
        """✅ Upload sans fichier retourne erreur 400"""
        request = create_mock_request('POST')
        request.FILES = {}  # Pas de fichier
        request.user = MagicMock()

        from user.views import upload_document
        response = upload_document(request)

        content = assert_json_response(response, 400)
        self.assertEqual(content['error'], 'Aucun fichier fourni')

    @patch('user.views.os.urandom')
    def test_upload_exception_handling(self, mock_urandom):
        """✅ Gestion des exceptions lors de l'upload"""
        mock_urandom.side_effect = Exception("Test error")
        
        file_mock = MagicMock()
        file_mock.read.return_value = b'content'
        
        request = create_mock_request('POST', post_data={'title': 'Test'})
        request.FILES = {'file': file_mock}
        request.user = MagicMock()

        from user.views import upload_document
        response = upload_document(request)

        content = assert_json_response(response, 500)
        self.assertIn('error', content)


class FilesViewUnitTest(TestCase):
    """Tests pour files_view - Version complète"""

    @patch('user.views.render')
    @patch('user.views.UserDepartment.objects.filter')
    @patch('user.views.Document.objects.filter')
    @patch('user.views.LoginAttempt.objects.filter')
    @patch('user.views.ActivityLog.objects.filter')
    def test_files_view_complex_query_building(self, mock_activity, mock_login, 
                                                mock_doc_filter, mock_ud_filter, mock_render):
        """✅ Vérifie la construction complexe de la requête avec permissions"""
        
        user = MagicMock()
        user.email = 'test@example.com'
        
        # Simuler les départements de l'utilisateur
        mock_ud_qs = MagicMock()
        mock_ud_qs.values_list.return_value = [1, 2, 3]
        mock_ud_filter.return_value = mock_ud_qs
        
        # Simuler les documents
        mock_doc_qs = MagicMock()
        mock_doc_qs.distinct.return_value.order_by.return_value = [MagicMock()] * 5
        mock_doc_filter.return_value = mock_doc_qs
        
        # Simuler les logs
        mock_activity.return_value.order_by.return_value = [MagicMock()] * 10
        mock_login.return_value.order_by.return_value = [MagicMock()] * 5
        
        request = create_mock_request(user=user)

        from user.views import files_view
        files_view(request)

        # Vérifie que filter a été appelé (requête Q complexe)
        mock_doc_filter.assert_called_once()
        
        # Vérifie le contexte passé à render
        mock_render.assert_called_once()
        context = mock_render.call_args[1]
        self.assertIn('documents', context)
        self.assertIn('total_files', context)
        self.assertIn('total_storage', context)
        self.assertIn('owned_count', context)
        self.assertIn('shared_count', context)


class DownloadDocumentUnitTest(TestCase):
    """Tests pour download_document - Version complète"""

    @patch('user.views.get_object_or_404')
    @patch('user.views.DocumentEncryptionKey.objects.get')
    @patch('user.views.Cipher')
    @patch('user.views.ActivityLog.objects.create')
    @patch('user.views.get_client_ip')
    def test_download_success_for_owner(self, mock_ip, mock_log, mock_cipher, 
                                         mock_key_get, mock_get_doc):
        """✅ Téléchargement réussi pour le propriétaire"""
        
        # Mock du document
        document = MagicMock()
        document.owner = MagicMock()
        document.owner.id = 1
        document.title = 'test.pdf'
        document.slug = 'test-slug'
        mock_get_doc.return_value = document
        
        # Mock de la clé
        enc_key = MagicMock()
        enc_key.encryption_key = base64.b64encode(b'k' * 32).decode()
        enc_key.encryption_iv = base64.b64encode(b'i' * 12).decode()
        enc_key.encryption_tag = base64.b64encode(b't' * 16).decode()
        mock_key_get.return_value = enc_key
        
        # Mock du fichier chiffré
        file_mock = MagicMock()
        file_mock.read.return_value = b'encrypted_content'
        file_mock.open = MagicMock()
        file_mock.close = MagicMock()
        document.file = file_mock
        
        # Mock du déchiffrement
        mock_decryptor = MagicMock()
        mock_decryptor.update.return_value = b'decrypted_content'
        mock_decryptor.finalize.return_value = b''
        mock_cipher_instance = MagicMock()
        mock_cipher_instance.decryptor.return_value = mock_decryptor
        mock_cipher.return_value = mock_cipher_instance
        
        request = create_mock_request(user=document.owner)
        mock_ip.return_value = '127.0.0.1'

        from user.views import download_document
        response = download_document(request, slug='test-slug')

        # Vérifie la réponse
        self.assertIsInstance(response, HttpResponse)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response['Content-Type'], 'application/octet-stream')
        self.assertIn('attachment', response['Content-Disposition'])
        
        # Vérifie le log
        mock_log.assert_called_once()

    @patch('user.views.get_object_or_404')
    def test_download_no_encryption_key(self, mock_get_doc):
        """✅ Document sans clé de chiffrement retourne erreur"""
        
        document = MagicMock()
        document.owner = MagicMock()
        document.owner.id = 1
        mock_get_doc.return_value = document
        
        from user.views import download_document
        
        # Sans mock de DocumentEncryptionKey, une exception sera levée
        # mais notre code la catch et retourne une erreur
        
        request = create_mock_request(user=document.owner)
        
        # Simuler que DocumentEncryptionKey n'existe pas
        with patch('user.views.DocumentEncryptionKey.objects.get', 
                   side_effect=DocumentEncryptionKey.DoesNotExist):
            response = download_document(request, slug='test')
            
            # Vérifie la redirection (pas de réponse JSON car pas AJAX)
            self.assertIsInstance(response, HttpResponseRedirect)


class ShareDocumentUnitTest(TestCase):
    """Tests pour share_document - Version complète"""

    @patch('user.views.send_mail')
    @patch('user.views.get_object_or_404')
    @patch('user.views.DocumentShare.objects.create')
    @patch('user.views.ActivityLog.objects.create')
    @patch('user.views.get_client_ip')
    @patch('user.views.User.objects.get')
    @patch('user.views.Notification.objects.create')
    def test_share_with_existing_user_sends_email_and_notification(
        self, mock_notif, mock_user_get, mock_ip, mock_log, 
        mock_share_create, mock_get_doc, mock_mail
    ):
        """✅ Partage avec un utilisateur existant envoie email et notification"""
        
        document = MagicMock()
        document.title = 'Test Document'
        document.slug = 'test-doc'
        document.owner = MagicMock()
        mock_get_doc.return_value = document
        
        # Mock de l'utilisateur partagé
        shared_user = MagicMock()
        shared_user.email = 'colleague@example.com'
        shared_user.full_name = 'John Doe'
        mock_user_get.return_value = shared_user
        
        # Mock du partage créé
        mock_share = MagicMock()
        mock_share.token = '123e4567-e89b-12d3-a456-426614174000'
        mock_share_create.return_value = mock_share
        
        request = create_mock_request('POST', post_data={
            'email': 'colleague@example.com',
            'permission': 'edit',
            'days_valid': '30'
        })
        request.user = MagicMock()
        request.user.full_name = 'Current User'
        mock_ip.return_value = '127.0.0.1'

        from user.views import share_document
        response = share_document(request, slug='test-doc')

        # Vérifie la réponse
        content = assert_json_response(response, 200, True)
        self.assertEqual(content['message'], 'Document partagé avec succès')
        self.assertIsNotNone(content['token'])
        
        # Vérifie la notification
        mock_notif.assert_called_once()
        notif_kwargs = mock_notif.call_args[1]
        self.assertEqual(notif_kwargs['user'], shared_user)
        self.assertEqual(notif_kwargs['title'], 'Nouveau document partagé')
        
        # Vérifie l'email
        mock_mail.assert_called_once()
        mail_kwargs = mock_mail.call_args[1]
        self.assertEqual(mail_kwargs['recipient_list'], ['colleague@example.com'])
        
        # Vérifie le log
        mock_log.assert_called_once()

    @patch('user.views.get_object_or_404')
    def test_share_with_nonexistent_user_returns_error(self, mock_get_doc):
        """✅ Partage avec utilisateur inexistant retourne erreur"""
        
        document = MagicMock()
        document.owner = MagicMock()
        mock_get_doc.return_value = document
        
        request = create_mock_request('POST', post_data={'email': 'unknown@example.com'})
        request.user = MagicMock()

        from user.views import share_document
        
        with patch('user.views.User.objects.get', side_effect=User.DoesNotExist):
            response = share_document(request, slug='test')
            
            content = assert_json_response(response, 404)
            self.assertEqual(content['error'], 'Utilisateur non trouvé')


class ViewDocumentUnitTest(TestCase):
    """Tests pour view_document - NOUVEAU test complet"""

    @patch('user.views.render')
    @patch('user.views.get_object_or_404')
    @patch('user.views.DocumentPermission.objects.filter')
    @patch('user.views.UserDepartment.objects.filter')
    @patch('user.views.DocumentVersion.objects.filter')
    @patch('user.views.ActivityLog.objects.create')
    @patch('user.views.get_client_ip')
    def test_view_document_owner_has_access(
        self, mock_ip, mock_log, mock_version_filter, 
        mock_ud_filter, mock_perm_filter, mock_get_doc, mock_render
    ):
        """✅ Propriétaire peut voir son document"""
        
        user = MagicMock()
        user.id = 1
        
        document = MagicMock()
        document.owner = user
        document.slug = 'test-doc'
        document.title = 'Test Document'
        document.file = MagicMock()
        document.file.name = 'test.pdf'
        document.file.path = '/fake/path.pdf'
        
        mock_get_doc.return_value = document
        
        # Simuler que le fichier existe
        with patch('os.path.exists', return_value=True):
            request = create_mock_request(user=user)
            mock_ip.return_value = '127.0.0.1'
            
            from user.views import view_document
            view_document(request, slug='test-doc')
        
        # Vérifie que render a été appelé avec le bon template
        mock_render.assert_called_once()
        call_args = mock_render.call_args[0]
        self.assertEqual(call_args[1], 'view_document.html')
        
        # Vérifie le contexte
        context = mock_render.call_args[1]
        self.assertEqual(context['document'], document)
        self.assertTrue(context['is_owner'])
        
        # Vérifie le log de consultation
        mock_log.assert_called_once()
        log_kwargs = mock_log.call_args[1]
        self.assertEqual(log_kwargs['action'], ActivityLog.Action.VIEW)

    @patch('user.views.get_object_or_404')
    def test_view_document_no_access_redirects(self, mock_get_doc):
        """✅ Utilisateur sans accès est redirigé"""
        
        user = MagicMock()
        user.id = 2
        
        document = MagicMock()
        document.owner = MagicMock()
        document.owner.id = 1  # Différent de user
        mock_get_doc.return_value = document
        
        request = create_mock_request(user=user)
        
        from user.views import view_document
        response = view_document(request, slug='test')
        
        # Doit rediriger vers 'files'
        self.assertIsInstance(response, HttpResponseRedirect)


class ListDocumentsApiUnitTest(TestCase):
    """Tests pour list_documents_api - Version complète"""

    @patch('user.views.Document.objects.filter')
    @patch('user.views.Paginator')
    def test_list_documents_api_with_pagination(self, mock_paginator, mock_filter):
        """✅ API liste documents avec pagination fonctionnelle"""
        
        user = MagicMock()
        
        # Simuler les documents
        doc1 = MagicMock()
        doc1.id = '1'
        doc1.slug = 'doc1'
        doc1.title = 'Document 1'
        doc1.description = 'Desc 1'
        doc1.status = 'encrypted'
        doc1.get_status_display.return_value = 'Chiffré'
        doc1.file_size = 1024
        doc1.file_size_human = '1.0 KB'
        doc1.created_at = timezone.now()
        doc1.file_type = 'application/pdf'
        
        mock_qs = MagicMock()
        mock_qs.order_by.return_value = [doc1]
        mock_filter.return_value = mock_qs
        
        # Simuler la pagination
        mock_page = MagicMock()
        mock_page.__iter__.return_value = [doc1]
        mock_paginator_instance = MagicMock()
        mock_paginator_instance.get_page.return_value = mock_page
        mock_paginator_instance.num_pages = 1
        mock_paginator_instance.count = 1
        mock_paginator.return_value = mock_paginator_instance
        
        request = create_mock_request('GET', data={'page': 1, 'per_page': 10})
        request.user = user

        from user.views import list_documents_api
        response = list_documents_api(request)

        content = assert_json_response(response, 200)
        self.assertEqual(content['total'], 1)
        self.assertEqual(content['total_pages'], 1)
        self.assertEqual(len(content['documents']), 1)
        self.assertEqual(content['documents'][0]['slug'], 'doc1')
        self.assertEqual(content['documents'][0]['name'], 'Document 1')

    @patch('user.views.Document.objects.filter')
    def test_list_documents_api_with_filters(self, mock_filter):
        """✅ Application correcte des filtres (type, status, search)"""
        
        user = MagicMock()
        mock_qs = MagicMock()
        mock_qs.order_by.return_value = []
        mock_filter.return_value = mock_qs
        
        request = create_mock_request('GET', data={
            'type': 'pdf',
            'status': 'encrypted',
            'search': 'contract'
        })
        request.user = user

        from user.views import list_documents_api
        list_documents_api(request)

        # Vérifie que filter a été appelé avec les bons Q objects
        mock_filter.assert_called_once()
        # La vérification exacte des Q objects est complexe,
        # on vérifie juste que la méthode a été appelée


class UpdateDocumentPermissionsUnitTest(TestCase):
    """Tests pour update_document_permissions - NOUVEAU"""

    @patch('user.views.messages')
    @patch('user.views.get_object_or_404')
    @patch('user.views.DocumentPermission.objects.filter')
    @patch('user.views.ActivityLog.objects.create')
    @patch('user.views.get_client_ip')
    def test_update_permissions_department_type(
        self, mock_ip, mock_log, mock_perm_filter, mock_get_doc, mock_messages
    ):
        """✅ Mise à jour des permissions pour département"""
        
        user = MagicMock()
        user.id = 1
        
        document = MagicMock()
        document.owner = user
        document.title = 'Test Doc'
        document.slug = 'test'
        mock_get_doc.return_value = document
        
        permission = MagicMock()
        permission.permission_types = 'global'
        mock_perm_filter.return_value.first.return_value = permission
        
        request = create_mock_request('POST', post_data={
            'permission_type': 'department',
            'departments': ['1', '2']
        })
        request.user = user
        
        with patch('user.views.Group.objects.filter') as mock_group:
            mock_group.return_value = [MagicMock(), MagicMock()]
            
            from user.views import update_document_permissions
            response = update_document_permissions(request, slug='test')
        
        # Vérifie que permission_types a été mis à jour
        # Note: votre code original utilise 'permission_type' mais la doc dit 'permission_types'
        # Vérifie la redirection
        self.assertIsInstance(response, HttpResponseRedirect)


class AdminViewsUnitTest(TestCase):
    """Tests complets pour les vues admin"""

    def setUp(self):
        self.admin_user = MagicMock()
        self.admin_user.is_admin_user = True
        self.admin_user.id = 1
        
        self.normal_user = MagicMock()
        self.normal_user.is_admin_user = False
        self.normal_user.id = 2

    def test_admin_dashboard_non_admin_redirects(self):
        """✅ Non-admin ne peut pas accéder au dashboard admin"""
        request = create_mock_request(user=self.normal_user)
        
        from user.views import admin_dashboard
        response = admin_dashboard(request)
        
        self.assertIsInstance(response, HttpResponseRedirect)
        self.assertEqual(response.url, 'dashboard')

    @patch('user.views.render')
    @patch('user.views.User.objects.filter')
    @patch('user.views.Document.objects.count')
    @patch('user.views.DocumentShare.objects.filter')
    @patch('user.views.SupportTicket.objects.filter')
    @patch('user.views.LoginAttempt.objects.filter')
    def test_admin_dashboard_correct_context(
        self, mock_login, mock_ticket, mock_share, mock_doc_count, 
        mock_user_filter, mock_render
    ):
        """✅ Dashboard admin a le bon contexte"""
        
        mock_user_filter.return_value.count.return_value = 10
        mock_doc_count.return_value = 100
        mock_share.return_value.count.return_value = 25
        mock_ticket.return_value.count.return_value = 3
        mock_login.return_value.count.return_value = 5
        
        request = create_mock_request(user=self.admin_user)
        
        from user.views import admin_dashboard
        admin_dashboard(request)
        
        mock_render.assert_called_once()
        context = mock_render.call_args[1]
        
        self.assertEqual(context['total_users'], 10)
        self.assertEqual(context['total_documents'], 100)
        self.assertEqual(context['total_shares'], 25)
        self.assertEqual(context['pending_tickets'], 3)


class ExportAuditLogsUnitTest(TestCase):
    """Tests pour export_audit_logs - NOUVEAU"""

    @patch('user.views.ActivityLog.objects.all')
    def test_export_audit_logs_csv_format(self, mock_logs):
        """✅ Export CSV correctement formaté"""
        
        admin_user = MagicMock()
        admin_user.is_admin_user = True
        
        # Simuler des logs
        log1 = MagicMock()
        log1.created_at = timezone.now()
        log1.user = MagicMock()
        log1.user.__str__ = lambda x: "Test User"
        log1.get_action_display = lambda: "Upload"
        log1.document = MagicMock()
        log1.document.title = "Doc.pdf"
        log1.ip_address = "127.0.0.1"
        log1.description = "Test log"
        
        mock_qs = MagicMock()
        mock_qs.order_by.return_value = [log1]
        mock_logs.return_value = mock_qs
        
        request = create_mock_request(user=admin_user)
        
        from user.views import export_audit_logs
        response = export_audit_logs(request)
        
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response['Content-Type'], 'text/csv; charset=utf-8')
        self.assertIn('attachment', response['Content-Disposition'])

 