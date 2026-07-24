# user/notification_utils.py

from user.models import Notification
from authentification.models import User
from django.db.models import Q

def send_document_notification(document, recipients, sender, action='partagé'):
    """
    Envoie une notification à une liste de destinataires pour un document.
    - recipients : queryset ou liste d'utilisateurs (exclut automatiquement l'émetteur)
    - sender : l'utilisateur qui partage
    - action : 'partagé' ou 'créé' (pour le message)
    """
    if not recipients:
        return

    title = f"📄 Nouveau document {action}"
    message = f"{sender.full_name} a {action} le document '{document.title}' avec vous."

    # Créer une notification pour chaque destinataire (sauf l'émetteur)
    for user in recipients:
        if user == sender:
            continue
        Notification.objects.create(
            user=user,
            title=title,
            message=message,
            type=Notification.Type.INFO,
        )