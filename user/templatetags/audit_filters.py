# user/templatetags/audit_filters.py

from django import template

register = template.Library()

@register.filter
def contains_failure(text):
    """Vérifie si le texte contient des mots-clés d'échec."""
    if not text:
        return False
    text_lower = text.lower()
    keywords = ['échec', 'invalide', 'incorrect', 'blocage', 'expiré', 'refus', 'erreur']
    return any(keyword in text_lower for keyword in keywords)