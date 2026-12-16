"""
Générateur de trafic SIMULÉ (mode démo du dashboard et aperçu du rapport).

Les IP viennent des plages réservées à la documentation (RFC 5737) :
aucune vraie machine, aucune vraie personne. Les proportions s'inspirent de
ce qu'on observe classiquement sur un honeypot web exposé sur Internet.
"""
import random
from datetime import datetime, timedelta, timezone

ORIGINS = [  # (pays, code, ville, lat, lon, poids)
    ("États-Unis", "US", "Ashburn", 39.04, -77.49, 16), ("États-Unis", "US", "San José", 37.34, -121.89, 7),
    ("Chine", "CN", "Shanghai", 31.23, 121.47, 10), ("Chine", "CN", "Pékin", 39.9, 116.4, 7),
    ("Pays-Bas", "NL", "Amsterdam", 52.37, 4.9, 9), ("Allemagne", "DE", "Francfort", 50.11, 8.68, 8),
    ("Russie", "RU", "Moscou", 55.75, 37.62, 6), ("Singapour", "SG", "Singapour", 1.35, 103.82, 6),
    ("France", "FR", "Roubaix", 50.69, 3.18, 5), ("Royaume-Uni", "GB", "Londres", 51.51, -0.13, 5),
    ("Inde", "IN", "Mumbai", 19.08, 72.88, 5), ("Brésil", "BR", "São Paulo", -23.55, -46.63, 4),
    ("Viêt Nam", "VN", "Hanoï", 21.03, 105.85, 4), ("Corée du Sud", "KR", "Séoul", 37.57, 126.98, 3),
    ("Indonésie", "ID", "Jakarta", -6.2, 106.85, 3), ("Hong Kong", "HK", "Hong Kong", 22.32, 114.17, 3),
    ("Japon", "JP", "Tokyo", 35.68, 139.69, 2), ("Canada", "CA", "Toronto", 43.65, -79.38, 2),
    ("Ukraine", "UA", "Kiev", 50.45, 30.52, 2), ("Iran", "IR", "Téhéran", 35.69, 51.39, 2),
    ("Turquie", "TR", "Istanbul", 41.01, 28.98, 2), ("Bulgarie", "BG", "Sofia", 42.7, 23.32, 2),
    ("Roumanie", "RO", "Bucarest", 44.43, 26.1, 2), ("Afrique du Sud", "ZA", "Johannesburg", -26.2, 28.05, 1),
    ("Argentine", "AR", "Buenos Aires", -34.6, -58.38, 1), ("Mexique", "MX", "Mexico", 19.43, -99.13, 1),
    ("Nigeria", "NG", "Lagos", 6.52, 3.38, 1), ("Australie", "AU", "Sydney", -33.87, 151.21, 1),
    ("Pologne", "PL", "Varsovie", 52.23, 21.01, 1), ("Thaïlande", "TH", "Bangkok", 13.75, 100.5, 1),
]

# (méthode, chemin, catégorie, statut, poids)
PATHS = [
    ("GET", "/", "scan", 200, 18), ("GET", "/.env", "secrets", 200, 14), ("GET", "/wp-login.php", "wordpress", 200, 10),
    ("GET", "/xmlrpc.php", "wordpress", 405, 4), ("GET", "/wp-admin/", "wordpress", 302, 5),
    ("GET", "/.git/config", "secrets", 200, 7), ("GET", "/wp-json/wp/v2/users", "wordpress", 200, 3),
    ("GET", "/phpmyadmin/", "phpmyadmin", 200, 4), ("GET", "/pma/", "phpmyadmin", 200, 2),
    ("GET", "/phpMyAdmin/index.php", "phpmyadmin", 200, 2), ("GET", "/myadmin/", "phpmyadmin", 200, 1),
    ("GET", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "exploit", 404, 5),
    ("POST", "/cgi-bin/.%2e/.%2e/.%2e/.%2e/bin/sh", "exploit", 404, 3),
    ("GET", "/actuator/env", "exploit", 404, 2), ("GET", "/solr/admin/info/system", "exploit", 404, 1),
    ("GET", "/owa/auth/logon.aspx", "exploit", 404, 1), ("GET", "/remote/login", "exploit", 404, 1),
    ("GET", "/_ignition/execute-solution", "exploit", 404, 1), ("GET", "/geoserver/web/", "exploit", 404, 1),
    ("POST", "/boaform/admin/formLogin", "shell", 404, 2), ("GET", "/shell.php", "shell", 404, 2),
    ("GET", "/wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php", "wordpress", 404, 2),
    ("GET", "/alfa.php", "shell", 404, 1), ("GET", "/wso.php", "shell", 404, 1),
    ("GET", "/wp-content/uploads/xx.php", "shell", 404, 1), ("POST", "/setup.cgi", "shell", 404, 1),
    ("GET", "/backup.sql", "secrets", 404, 2), ("GET", "/wp-config.php.bak", "secrets", 404, 2),
    ("GET", "/.aws/credentials", "secrets", 404, 2), ("GET", "/phpinfo.php", "secrets", 404, 2),
    ("GET", "/config.json", "secrets", 404, 1), ("GET", "/server-status", "secrets", 404, 1),
    ("GET", "/admin", "admin", 404, 3), ("GET", "/login", "admin", 404, 2), ("GET", "/administrator/", "admin", 404, 1),
    ("GET", "/robots.txt", "scan", 200, 3), ("GET", "/favicon.ico", "scan", 204, 3), ("GET", "/sitemap.xml", "scan", 404, 2),
]

TOOLS = [  # (outil, user-agent, poids)
    ("Navigateur (ou se fait passer pour)", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36", 30),
    ("Go-http-client", "Go-http-client/1.1", 14), ("python-requests", "python-requests/2.31.0", 11),
    ("curl", "curl/7.88.1", 8), ("zgrab", "Mozilla/5.0 zgrab/0.x", 7), ("Censys", "Mozilla/5.0 (compatible; CensysInspect/1.1)", 5),
    ("Palo Alto Expanse", "Expanse, a Palo Alto Networks company, searches across the global IPv4 space", 4),
    ("Nuclei", "Mozilla/5.0 (Nuclei - Open-source project (github.com/projectdiscovery/nuclei))", 3),
    ("WPScan", "WPScan v3.8.25 (https://wpscan.com/wordpress-security-scanner)", 2),
    ("Aucun user-agent", "", 6), ("libwww-perl", "libwww-perl/6.72", 2), ("Java", "Java/1.8.0_402", 1),
    ("Autres robots d'indexation", "Mozilla/5.0 (compatible; SemrushBot/7~bl)", 2),
]

USERS = ["admin"] * 14 + ["administrator", "root", "wordpress", "user", "test", "editor", "webmaster", "demo", "atelier", "wp_admin"]
PASSWORDS = ["123456", "admin", "password", "admin123", "12345678", "123456789", "qwerty", "1234", "pass", "wordpress",
             "admin@123", "Password1", "letmein", "welcome", "abc123", "111111", "atelier2024", "P@ssw0rd", "root", "test"]
PMA_USERS = ["root"] * 6 + ["admin", "pma", "mysql", "phpmyadmin"]
PMA_PASSWORDS = ["", "root", "toor", "123456", "password", "mysql", "admin", "root123"]

_ow = [o[5] for o in ORIGINS]
_pw = [p[4] for p in PATHS]
_tw = [t[2] for t in TOOLS]


def demo_ip() -> str:
    # Plages réservées à la documentation (RFC 5737) : aucune vraie IP.
    return f'{random.choice(["192.0.2", "198.51.100", "203.0.113"])}.{random.randint(1, 254)}'


def origin() -> dict:
    o = random.choices(ORIGINS, _ow)[0]
    return {"country": o[0], "cc": o[1], "city": o[2],
            "lat": o[3] + random.uniform(-1.2, 1.2), "lon": o[4] + random.uniform(-1.2, 1.2)}


def burst(ts: str | None = None) -> tuple[str, dict, list[dict]]:
    """Une « visite » de bot : quelques requêtes (et parfois une rafale de mots de passe).
    Renvoie (ip, géoloc, [événements au format du piège])."""
    ts = ts or datetime.now(timezone.utc).isoformat(timespec="seconds")
    ip, g = demo_ip(), origin()
    tool, ua, _ = random.choices(TOOLS, _tw)[0]
    evs = []
    for _ in range(random.choice([1, 1, 1, 2, 3, 5])):
        m, p, c, st, _w = random.choices(PATHS, _pw)[0]
        evs.append({"ts": ts, "type": "http", "ip": ip, "method": m, "path": p, "cat": c,
                    "status": st, "ua": ua, "tool": tool})
    r = random.random()
    if r < 0.10:   # attaque par dictionnaire sur wp-login.php
        for _ in range(random.randint(1, 4)):
            evs.append({"ts": ts, "type": "http", "ip": ip, "method": "POST", "path": "/wp-login.php",
                        "cat": "wordpress", "status": 200, "ua": ua, "tool": tool})
            evs.append({"ts": ts, "type": "login", "ip": ip, "target": "wordpress",
                        "username": random.choice(USERS), "password": random.choice(PASSWORDS), "tool": tool})
    elif r < 0.15:  # system.multicall : des dizaines de mots de passe en une requête
        evs.append({"ts": ts, "type": "http", "ip": ip, "method": "POST", "path": "/xmlrpc.php",
                    "cat": "wordpress", "status": 200, "ua": ua, "tool": tool})
        u = random.choice(USERS)
        for pw in random.sample(PASSWORDS, random.randint(3, 8)):
            evs.append({"ts": ts, "type": "login", "ip": ip, "target": "xmlrpc",
                        "username": u, "password": pw, "tool": tool})
    elif r < 0.19:
        evs.append({"ts": ts, "type": "http", "ip": ip, "method": "POST", "path": "/phpmyadmin/index.php",
                    "cat": "phpmyadmin", "status": 200, "ua": ua, "tool": tool})
        evs.append({"ts": ts, "type": "login", "ip": ip, "target": "phpmyadmin",
                    "username": random.choice(PMA_USERS), "password": random.choice(PMA_PASSWORDS), "tool": tool})
    return ip, g, evs


# Profil horaire (UTC) : les bots tournent jour et nuit, avec des pics.
HOUR_WEIGHTS = [6, 5, 5, 6, 7, 8, 9, 8, 7, 7, 8, 9, 10, 11, 12, 11, 10, 9, 10, 12, 13, 11, 9, 7]


def past_ts(max_hours: float = 24, now: datetime | None = None) -> str:
    """Horodatage aléatoire dans les `max_hours` dernières heures, selon HOUR_WEIGHTS."""
    now = now or datetime.now(timezone.utc)
    for _ in range(50):
        t = now - timedelta(seconds=random.uniform(0, max_hours * 3600))
        if random.random() < HOUR_WEIGHTS[t.hour] / 13:
            break
    return t.isoformat(timespec="seconds")
