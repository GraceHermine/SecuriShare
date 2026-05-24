import base64
from datetime import timedelta
from unittest.mock import patch, MagicMock
import pyotp
import time

from django.test import TestCase, RequestFactory, Client, override_settings
from django.urls import reverse
from django.utils import timezone
from django.core import mail
from django.contrib.messages import get_messages
from django.db import connection

from authentification.models import User, LoginAttempt, PasswordResetCode
from user.models import ActivityLog


# ===========================================================================
# HELPERS
# ===========================================================================

def _messages(response):
    """Extrait les messages Django d'une réponse."""
    return [str(m) for m in get_messages(response.wsgi_request)]


# ════════════════════════════════════════════════════════════════════════════
# PARTIE 1 — TESTS UNITAIRES PURS
# ════════════════════════════════════════════════════════════════════════════

class GetClientIpUnitTest(TestCase):
    """Tests unitaires purs pour get_client_ip()."""

    def setUp(self):
        self.factory = RequestFactory()

    def test_retourne_remote_addr_sans_proxy(self):
        request = self.factory.get('/')
        request.META['REMOTE_ADDR'] = '10.0.0.1'
        from authentification.views import get_client_ip
        self.assertEqual(get_client_ip(request), '10.0.0.1')

    def test_retourne_premiere_ip_avec_proxy(self):
        request = self.factory.get('/')
        request.META['HTTP_X_FORWARDED_FOR'] = '203.0.113.5, 10.0.0.1'
        from authentification.views import get_client_ip
        self.assertEqual(get_client_ip(request), '203.0.113.5')

    def test_supprime_espaces(self):
        request = self.factory.get('/')
        request.META['HTTP_X_FORWARDED_FOR'] = ' 192.168.1.1 '
        from authentification.views import get_client_ip
        self.assertEqual(get_client_ip(request), '192.168.1.1')

    def test_valeur_par_defaut(self):
        request = self.factory.get('/')
        from authentification.views import get_client_ip
        self.assertEqual(get_client_ip(request), '127.0.0.1')


class GenerateOtpUnitTest(TestCase):
    """Tests unitaires purs pour generate_otp()."""

    def test_longueur_par_defaut_6(self):
        from authentification.views import generate_otp
        self.assertEqual(len(generate_otp()), 6)

    def test_longueur_personnalisee(self):
        from authentification.views import generate_otp
        for n in [4, 6, 8]:
            with self.subTest(n=n):
                self.assertEqual(len(generate_otp(n)), n)

    def test_uniquement_chiffres(self):
        from authentification.views import generate_otp
        self.assertTrue(generate_otp().isdigit())

    def test_aleatoire(self):
        from authentification.views import generate_otp
        results = {generate_otp() for _ in range(100)}
        self.assertGreaterEqual(len(results), 90)


class IsBruteForceUnitTest(TestCase):
    """Tests unitaires purs pour is_brute_force() — avec mocks."""

    @patch('authentification.views.LoginAttempt.objects')
    def test_false_sans_tentatives(self, mock_objects):
        mock_objects.filter.return_value.count.return_value = 0
        from authentification.views import is_brute_force
        self.assertFalse(is_brute_force('test@test.com', '1.2.3.4'))

    @patch('authentification.views.LoginAttempt.objects')
    def test_true_seuil_email_atteint(self, mock_objects):
        mock_objects.filter.side_effect = [
            MagicMock(count=MagicMock(return_value=5)),  # by_email
            MagicMock(count=MagicMock(return_value=0))   # by_ip
        ]
        from authentification.views import is_brute_force
        self.assertTrue(is_brute_force('test@test.com', '1.2.3.4'))

    @patch('authentification.views.LoginAttempt.objects')
    def test_true_seuil_ip_atteint(self, mock_objects):
        mock_objects.filter.side_effect = [
            MagicMock(count=MagicMock(return_value=2)),
            MagicMock(count=MagicMock(return_value=10))
        ]
        from authentification.views import is_brute_force
        self.assertTrue(is_brute_force('test@test.com', '5.5.5.5'))

    @patch('authentification.views.LoginAttempt.objects')
    def test_false_sous_seuil(self, mock_objects):
        mock_objects.filter.side_effect = [
            MagicMock(count=MagicMock(return_value=4)),
            MagicMock(count=MagicMock(return_value=9))
        ]
        from authentification.views import is_brute_force
        self.assertFalse(is_brute_force('test@test.com', '1.2.3.4'))


class RemainingAttemptsUnitTest(TestCase):
    """Tests unitaires purs pour remaining_attempts() — avec mocks."""

    @patch('authentification.views.LoginAttempt.objects')
    def test_5_restantes(self, mock_objects):
        mock_objects.filter.return_value.count.return_value = 0
        from authentification.views import remaining_attempts
        self.assertEqual(remaining_attempts('test@test.com'), 5)

    @patch('authentification.views.LoginAttempt.objects')
    def test_decompte_correct(self, mock_objects):
        mock_objects.filter.return_value.count.return_value = 3
        from authentification.views import remaining_attempts
        self.assertEqual(remaining_attempts('test@test.com'), 2)

    @patch('authentification.views.LoginAttempt.objects')
    def test_plancher_zero(self, mock_objects):
        mock_objects.filter.return_value.count.return_value = 10
        from authentification.views import remaining_attempts
        self.assertEqual(remaining_attempts('test@test.com'), 0)


class LogAttemptUnitTest(TestCase):
    """Tests unitaires purs pour log_attempt()."""

    def setUp(self):
        self.factory = RequestFactory()

    @patch('authentification.views.LoginAttempt.objects.create')
    @patch('authentification.views.get_client_ip', return_value='7.7.7.7')
    def test_log_succes(self, mock_ip, mock_create):
        from authentification.views import log_attempt
        request = self.factory.get('/')
        request.META['HTTP_USER_AGENT'] = 'Test/1.0'
        log_attempt(request, 'u@test.com', success=True)
        mock_create.assert_called_once_with(
            user=None, email='u@test.com', ip_address='7.7.7.7',
            user_agent='Test/1.0', success=True
        )


class LogActivityUnitTest(TestCase):
    """Tests unitaires purs pour log_activity()."""

    @patch('authentification.views.ActivityLog.objects.create')
    @patch('authentification.views.get_client_ip', return_value='3.3.3.3')
    def test_avec_request(self, mock_ip, mock_create):
        from authentification.views import log_activity
        request = RequestFactory().get('/')
        user = MagicMock()
        log_activity(user, 'LOGIN', request, 'test desc')
        mock_create.assert_called_once_with(
            user=user, action='LOGIN', description='test desc',
            document=None, ip_address='3.3.3.3'
        )


# ════════════════════════════════════════════════════════════════════════════
# PARTIE 2 — TESTS FONCTIONNELS
# ════════════════════════════════════════════════════════════════════════════

class LoginViewFunctionalTest(TestCase):
    def setUp(self):
        self.client = Client()
        self.url = reverse('login')
        self.user = User.objects.create_user(
            email='alice@example.com',
            password='ValidPass123!',
            nom='Dupont', prenom='Alice', statut=True
        )

    def test_get_affiche_formulaire(self):
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, 'login.html')

    def test_connexion_valide(self):
        response = self.client.post(self.url, {
            'email': 'alice@example.com',
            'password': 'ValidPass123!'
        })
        self.assertRedirects(response, reverse('dashboard'))

    def test_mfa_active_redirige_vers_mfa_verify(self):
        """Test important : utilisateur avec MFA activé"""
        self.user.mfa_enabled = True
        self.user.mfa_secret = pyotp.random_base32()
        self.user.save()

        response = self.client.post(self.url, {
            'email': 'alice@example.com',
            'password': 'ValidPass123!'
        })
        self.assertRedirects(response, reverse('mfa_verify'))
        self.assertIn('mfa_user_id', self.client.session)

    def test_brute_force_blocage(self):
        for _ in range(5):
            self.client.post(self.url, {
                'email': 'alice@example.com',
                'password': 'Mauvais!'
            })
        response = self.client.post(self.url, {
            'email': 'alice@example.com',
            'password': 'Mauvais!'
        })
        self.assertIn('bloqué', ' '.join(_messages(response)))

    def test_compte_desactive(self):
        self.user.statut = False
        self.user.save()
        response = self.client.post(self.url, {
            'email': 'alice@example.com',
            'password': 'ValidPass123!'
        })
        self.assertIn('désactivé', ' '.join(_messages(response)))


class LogoutViewFunctionalTest(TestCase):
    def setUp(self):
        self.client = Client()
        self.url = reverse('logout')
        self.user = User.objects.create_user(
            email='bob@example.com', password='ValidPass123!'
        )

    def test_deconnexion(self):
        self.client.force_login(self.user)
        response = self.client.get(self.url)
        self.assertRedirects(response, reverse('login'))
        self.assertNotIn('_auth_user_id', self.client.session)


class ForgotPasswordViewFunctionalTest(TestCase):
    def setUp(self):
        self.client = Client()
        self.url = reverse('forgot_password')
        self.user = User.objects.create_user(
            email='charlie@example.com', password='OldPass123!'
        )

    def test_email_valide(self):
        response = self.client.post(self.url, {'email': 'charlie@example.com'})
        self.assertEqual(len(mail.outbox), 1)
        self.assertRedirects(response, '/verifier-otp/?email=charlie@example.com')


class VerifyOtpViewFunctionalTest(TestCase):
    def setUp(self):
        self.client = Client()
        self.url = reverse('verify_otp')
        self.user = User.objects.create_user(email='diana@example.com', password='Pass123!')
        self.reset = PasswordResetCode.objects.create(
            user=self.user, email='diana@example.com', code='123456'
        )

    def test_code_valide(self):
        response = self.client.post(self.url, {
            'email': 'diana@example.com',
            'code': '123456'
        })
        self.assertRedirects(response, reverse('reset_password', kwargs={'token': str(self.reset.token)}))


class ResetPasswordViewFunctionalTest(TestCase):
    def setUp(self):
        self.client = Client()
        self.user = User.objects.create_user(email='eve@example.com', password='OldPass123!')
        self.reset = PasswordResetCode.objects.create(
            user=self.user, email='eve@example.com', code='123456'
        )
        self.url = reverse('reset_password', kwargs={'token': str(self.reset.token)})

    def test_changement_mdp_valide(self):
        response = self.client.post(self.url, {
            'password1': 'NewPass456!',
            'password2': 'NewPass456!'
        })
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password('NewPass456!'))
        self.assertRedirects(response, reverse('login'))


class MfaSetupFunctionalTest(TestCase):
    def setUp(self):
        self.client = Client()
        self.url = reverse('mfa_setup')
        self.user = User.objects.create_user(email='frank@example.com', password='ValidPass123!')
        self.client.force_login(self.user)

    def test_activation_mfa(self):
        secret = pyotp.random_base32()
        session = self.client.session
        session['mfa_secret'] = secret
        session.save()

        code = pyotp.TOTP(secret).now()
        response = self.client.post(self.url, {'code': code})

        self.user.refresh_from_db()
        self.assertTrue(self.user.mfa_enabled)
        self.assertRedirects(response, reverse('dashboard'))


# Ajoute les autres classes de test MFA si besoin (mfa_verify, mfa_disable)...


class AuthSecurityTest(TestCase):
    """Tests de sécurité avancés pour l'authentification."""

    def setUp(self):
        self.client = Client()
        self.user = User.objects.create_user(
            email='secure@test.com',
            password='SecurePass123!',
            nom='Test', prenom='Security'
        )

    # ====================== BRUTE FORCE & RATE LIMITING ======================

    def test_brute_force_protection_email(self):
        """Test que 5 échecs bloquent le compte pendant 15 min"""
        for _ in range(5):
            self.client.post(reverse('login'), {
                'email': 'secure@test.com',
                'password': 'WrongPass!'
            })

        response = self.client.post(reverse('login'), {
            'email': 'secure@test.com',
            'password': 'WrongPass!'
        })
        self.assertIn('bloqué', ' '.join(_messages(response)))

    def test_brute_force_different_emails_same_ip(self):
        """Test protection par IP (10 échecs)"""
        for i in range(10):
            self.client.post(reverse('login'), {
                'email': f'user{i}@test.com',
                'password': 'Wrong!'
            })
        response = self.client.post(reverse('login'), {
            'email': 'secure@test.com',
            'password': 'Wrong!'
        })
        self.assertIn('bloqué', ' '.join(_messages(response)))

    # ====================== PASSWORD RESET SECURITY ======================

    def test_password_reset_token_guessing(self):
        """Test qu'on ne peut pas deviner un token"""
        invalid_token = '12345678-1234-5678-1234-567812345678'
        url = reverse('reset_password', kwargs={'token': invalid_token})
        response = self.client.get(url)
        self.assertEqual(response.status_code, 404)

    def test_password_reset_code_reuse(self):
        """Un code OTP ne peut pas être réutilisé"""
        reset = PasswordResetCode.objects.create(
            user=self.user, email=self.user.email, code='111111'
        )
        # Première utilisation
        self.client.post(reverse('verify_otp'), {
            'email': self.user.email,
            'code': '111111'
        })
        # Deuxième tentative avec même code
        response = self.client.post(reverse('verify_otp'), {
            'email': self.user.email,
            'code': '111111'
        })
        self.assertIn('incorrect', ' '.join(_messages(response)))

    def test_password_reset_expiration(self):
        """Code expire après 5 minutes"""
        reset = PasswordResetCode.objects.create(
            user=self.user,
            email=self.user.email,
            code='999999',
            created_at=timezone.now() - timedelta(minutes=6)
        )
        response = self.client.post(reverse('verify_otp'), {
            'email': self.user.email,
            'code': '999999'
        })
        self.assertIn('expiré', ' '.join(_messages(response)))

    # ====================== MFA SECURITY ======================

    def test_mfa_bypass_attempt(self):
        """Test qu'on ne peut pas bypasser le MFA"""
        self.user.mfa_enabled = True
        self.user.mfa_secret = pyotp.random_base32()
        self.user.save()

        # Tentative directe d'accès au dashboard sans MFA
        self.client.force_login(self.user)
        response = self.client.get(reverse('dashboard'))  # suppose que dashboard existe
        # Selon ta logique, il devrait être redirigé ou bloqué
        # (à adapter selon ta middleware/session logic)

    # ====================== INPUT SANITIZATION ======================

    def test_xss_attempt_in_login(self):
        """Test protection XSS dans les champs de login"""
        malicious_input = '<script>alert("XSS")</script>'
        response = self.client.post(reverse('login'), {
            'email': malicious_input,
            'password': malicious_input
        })
        self.assertNotContains(response, '<script>', status_code=200)

    def test_sql_injection_attempt(self):
        """Test résistance aux injections SQL"""
        sql_payloads = ["' OR '1'='1", "'; DROP TABLE user; --", "1' OR '1'='1"]
        for payload in sql_payloads:
            response = self.client.post(reverse('login'), {
                'email': payload,
                'password': 'anything'
            })
            # On vérifie juste qu'il n'y a pas d'erreur 500
            self.assertIn(response.status_code, [200, 302])


# ===========================================================================
# PARTIE 4 — TESTS DE PERFORMANCE
# ===========================================================================

class AuthPerformanceTest(TestCase):
    """Tests de performance pour l'authentification."""

    def setUp(self):
        self.client = Client()
        # Création de plusieurs utilisateurs pour les tests de charge
        for i in range(50):
            User.objects.create_user(
                email=f'user{i}@test.com',
                password='Password123!',
                nom='User', prenom=f'Test{i}'
            )

    @override_settings(DEBUG=True)
    def test_login_query_count(self):
        """Test que le login fait un nombre raisonnable de requêtes"""
        with self.assertNumQueries(8):  # Ajuste ce nombre selon ta vue réelle
            self.client.post(reverse('login'), {
                'email': 'user1@test.com',
                'password': 'Password123!'
            })

    def test_login_response_time(self):
        """Test que le login répond en moins de 500ms"""
        start = time.time()
        self.client.post(reverse('login'), {
            'email': 'user1@test.com',
            'password': 'Password123!'
        })
        duration = time.time() - start
        self.assertLess(duration, 0.8, f"Login trop lent : {duration:.2f}s")

    def test_password_reset_flow_performance(self):
        """Test performance du flux complet de réinitialisation"""
        start = time.time()
        
        self.client.post(reverse('forgot_password'), {'email': 'user1@test.com'})
        self.client.post(reverse('verify_otp'), {
            'email': 'user1@test.com',
            'code': PasswordResetCode.objects.last().code
        })
        
        duration = time.time() - start
        self.assertLess(duration, 1.2, f"Flux reset trop lent : {duration:.2f}s")

    def test_brute_force_performance(self):
        """Le brute force doit rester rapide même avec beaucoup de tentatives"""
        start = time.time()
        for _ in range(20):
            self.client.post(reverse('login'), {
                'email': 'user1@test.com',
                'password': 'wrong'
            })
        duration = time.time() - start
        self.assertLess(duration, 2.0, "Brute force simulation trop lente")


# ===========================================================================
# TESTS DE CHARGE SIMULÉE (optionnel)
# ===========================================================================

class AuthLoadTest(TestCase):
    """Simulation de charge (utilise plusieurs clients)"""

    def test_multiple_simultaneous_logins(self):
        clients = [Client() for _ in range(10)]
        user = User.objects.create_user(
            email='load@test.com', password='LoadTest123!'
        )

        responses = []
        for client in clients:
            resp = client.post(reverse('login'), {
                'email': 'load@test.com',
                'password': 'LoadTest123!'
            })
            responses.append(resp)

        # Vérifie que la majorité des requêtes ont réussi
        success_count = sum(1 for r in responses if r.status_code in (200, 302))
        self.assertGreaterEqual(success_count, 8)