import requests
from django.core.cache import cache

def get_ip_info(ip):
    """Retourne les informations de géolocalisation pour une IP donnée."""
    # Ne pas géolocaliser les IP locales
    if ip.startswith(('127.', '192.168.', '10.', '172.16.', '172.17.', '172.18.', '172.19.', '172.20.', '172.21.', '172.22.', '172.23.', '172.24.', '172.25.', '172.26.', '172.27.', '172.28.', '172.29.', '172.30.', '172.31.', '::1')):
        return {
            'country': 'Local',
            'city': 'Local',
            'isp': 'Local',
            'org': 'Local',
            'as': 'Local',
        }
    # Clé de cache
    cache_key = f'ipinfo_{ip}'
    info = cache.get(cache_key)
    if info is not None:
        return info

    try:
        response = requests.get(f'http://ip-api.com/json/{ip}?fields=status,message,country,city,isp,org,as,query', timeout=5)
        if response.status_code == 200:
            data = response.json()
            if data.get('status') == 'success':
                info = {
                    'country': data.get('country', 'N/A'),
                    'city': data.get('city', 'N/A'),
                    'isp': data.get('isp', 'N/A'),
                    'org': data.get('org', 'N/A'),
                    'as': data.get('as', 'N/A'),
                }
                # Cache pour 24 heures
                cache.set(cache_key, info, 86400)
                return info
    except:
        pass
    # En cas d'échec, retourner des valeurs par défaut
    info = {'country': 'Inconnu', 'city': 'Inconnu', 'isp': 'Inconnu', 'org': 'Inconnu', 'as': 'Inconnu'}
    cache.set(cache_key, info, 3600)
    return info