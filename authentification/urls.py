from django.urls import path
from . import views


urlpatterns = [
    # ── Authentification ──────────────────────────────────
    path('',views.login_view,name='login'),
    path('logout/',views.logout_view,name='logout'),

    # ── acces à distance ──────────────────────────────────
    path('access-pending/', views.access_pending_view, name='access_pending'),

    # ── Réinitialisation mot de passe (3 étapes) ──────────
    path('mot-de-passe-oublie/',views.forgot_password_view, name='forgot_password'),
    path('nouveau-mdp/<uuid:token>/',views.reset_password_view,  name='reset_password'),

    # ── Vérification 2FA ────────────────────────────────
    path('mfa/setup/',views.setup_2fa_view, name='setup_2fa'),
    path('mfa/disable/',views.disable_2fa_view, name='disable_2fa'),

   
]