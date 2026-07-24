# Assurez-vous que cette fonction utilitaire est disponible (vous pouvez la définir dans le même fichier)
from authentification.models import UserDepartment
from django.utils import timezone
from django.db.models import Q


def user_can_access_document(user, document):
    """Vérifie si l'utilisateur a accès au document selon les politiques DocumentAccessPolicy."""
    if user == document.owner:
        return True
    if user.is_superuser:
        return True  # Les superadmins voient tout mais ne peuvent pas déchiffrer (sauf s'ils ont la clé)
    
    now = timezone.now()
    policies = document.access_policies.filter(is_active=True).filter(
        Q(expires_at__isnull=True) | Q(expires_at__gt=now)
    )
    
    for policy in policies:
        if policy.is_global:
            return True
        if policy.target_user == user:
            return True
        if policy.target_department and UserDepartment.objects.filter(
            user=user, department=policy.target_department
        ).exists():
            return True
    return False