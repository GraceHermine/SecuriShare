# user/management/commands/check_alert.py
from django.core.management.base import BaseCommand
from user.views import check_security_alerts

class Command(BaseCommand):
    help = 'Vérifie les alertes de sécurité SIEM'

    def handle(self, *args, **options):
        check_security_alerts()
        self.stdout.write(self.style.SUCCESS('Alertes vérifiées'))