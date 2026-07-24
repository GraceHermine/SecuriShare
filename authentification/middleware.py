# authentification/middleware.py

from django.shortcuts import redirect
from django.contrib import messages
from django.urls import reverse
from .models import RemoteAccessRequest, AllowedIPRange

class RemoteAccessMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.user.is_authenticated:
            # Exclure certaines URLs de la vérification
            excluded_paths = [
                '/logout/',
                '/admin/',
                '/mfa/',
                '/user/settings/',
                '/access-pending/',
                '/admin/approve-requests/',
            ]
            if not any(request.path.startswith(p) for p in excluded_paths):
                ip = self.get_client_ip(request)

                # Vérifier si l'IP est autorisée pour cet utilisateur
                if not AllowedIPRange.is_ip_allowed(ip, request.user):
                    # Vérifier s'il y a déjà une demande en attente pour cette IP
                    pending = RemoteAccessRequest.objects.filter(
                        user=request.user,
                        ip_address=ip,
                        status='pending'
                    ).exists()

                    if not pending:
                        RemoteAccessRequest.objects.create(
                            user=request.user,
                            ip_address=ip,
                            user_agent=request.META.get('HTTP_USER_AGENT', '')[:500]
                        )
                        messages.warning(
                            request,
                            f"⚠️ Nouvelle connexion détectée depuis l'IP {ip}. "
                            "En attente d'approbation par un administrateur."
                        )
                    return redirect('access_pending')

        return self.get_response(request)

    def get_client_ip(self, request):
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            return x_forwarded_for.split(',')[0].strip()
        return request.META.get('REMOTE_ADDR')