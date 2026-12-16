"""
Honeypot web basse interaction : faux WordPress + faux phpMyAdmin.

- Répond comme un vieux serveur Apache/PHP avec un WordPress mal entretenu.
- Journalise CHAQUE requête (URL, méthode, user-agent, outil détecté, catégorie)
  et chaque couple identifiant / mot de passe envoyé aux faux formulaires
  (wp-login.php, xmlrpc.php, phpMyAdmin).
- Fichiers JSON Lines, un par jour (UTC) : /data/events-AAAA-MM-JJ.jsonl,
  pensés pour le rapport « 30 jours » (voir dashboard/rapport.py).
- Tout est statique : aucune commande, aucun PHP, aucun fichier envoyé n'est
  exécuté ni enregistré sur disque. Aucune connexion sortante.
- Les « secrets » servis (.env, .git/config…) sont 100 % inventés.
"""
import asyncio
import html
import json
import logging
import os
import random
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote_plus

from aiohttp import web

DATA_DIR = Path(os.getenv("DATA_DIR", "/data"))
PORT = int(os.getenv("PORT", "8080"))
SITE_NAME = os.getenv("SITE_NAME", "Atelier Lumen")
MAX_BODY = 64 * 1024                       # on ne lit jamais plus que ça
MAX_FIELD = 300                            # longueur max d'un champ journalisé
MAX_DAY_MB = int(os.getenv("MAX_DAY_MB", "300"))  # garde-fou disque par jour
TRUST_PROXY = os.getenv("TRUST_PROXY", "0") == "1"  # seulement derrière TON proxy

logging.basicConfig(level=logging.INFO, format="%(asctime)s [trap] %(message)s")
log = logging.getLogger("trap")
logging.getLogger("aiohttp.access").setLevel(logging.WARNING)
logging.getLogger("aiohttp.server").setLevel(logging.CRITICAL)


# ------------------------------------------------------------ journal ---
def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def clip(v, n: int = MAX_FIELD):
    if v is None:
        return None
    v = str(v).replace("\x00", "")
    return v if len(v) <= n else v[:n] + "…"


_dropped = 0


def write_event(ev: dict) -> None:
    """Ajoute une ligne au fichier du jour. Garde-fou : MAX_DAY_MB par jour."""
    global _dropped
    day = ev["ts"][:10]
    path = DATA_DIR / f"events-{day}.jsonl"
    try:
        if path.exists() and path.stat().st_size > MAX_DAY_MB * 1024 * 1024:
            _dropped += 1
            if _dropped % 1000 == 1:
                log.warning("limite %s Mo/jour atteinte, événements ignorés", MAX_DAY_MB)
            return
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")
    except OSError as exc:
        log.error("écriture impossible : %s", exc)


def write_meta() -> None:
    """Date de première mise en ligne : sert à calculer « premier bot en X min »."""
    meta = DATA_DIR / "meta.json"
    if not meta.exists():
        meta.write_text(json.dumps({"first_start": now_iso(), "site": SITE_NAME}), encoding="utf-8")


# ---------------------------------------------- classification / outils ---
# (catégorie, regex sur le chemin en minuscules). Le premier qui matche gagne.
CATEGORIES = [
    ("secrets", r"(^|/)\.env|\.git/|\.svn/|\.aws/|\.ssh/|\.docker|config\.(json|ya?ml|php\.bak)|"
                r"wp-config\.php\.|\.(bak|old|sql|swp|save)$|backup|dump|credentials|\.htpasswd|"
                r"phpinfo|info\.php|server-status|\.ds_store|sftp-config|docker-compose"),
    ("exploit", r"phpunit|vendor/|\.\./|%2e%2e|etc/passwd|win\.ini|/actuator|/solr/|/jenkins|"
                r"/console|/manager/html|/owa/|/autodiscover|/ecp/|/remote/|/vpn|/sslvpn|/geoserver|"
                r"/telescope|/_ignition|/druid|/struts|\.action$|/hudson|/invoker|/jmx|/api/v\d|"
                r"/cgi|/sdk|/mgmt|/ws_utc|/weblogic|/nacos|/developmentserver|/global-protect|"
                r"/dana-na|/ui/vropspluginui|/mifs|/boaform|/portal|/cf_scripts|/\+cscoe\+"),
    ("shell", r"/(shell|cmd|c99|r57|wso|alfa|fm|filemanager|up(load)?|xx|byp|mini|1|x|a|s|ok)\.php$|"
              r"webshell|/cgi-bin/|\.(cgi|sh|pl)$|eval-stdin\.php|/boaform|/setup\.cgi|/hnap1|"
              r"/goform/|/shell\b|/bin/sh|\$\{jndi|/cmd\b"),
    ("phpmyadmin", r"php-?my-?admin|/pma|/myadmin|/mysql|/sqladmin|/dbadmin|/db/|/adminer|/sql/"),
    ("wordpress", r"wp-|xmlrpc\.php|/wordpress|/wp/|/blog/|/wp$|/feed|/\?author=|/author/"),
    ("admin", r"/admin|/administrator|/login|/user/login|/panel|/cpanel|/dashboard|/manager|/auth|/signin"),
    ("scan", r".*"),
]
CATEGORIES = [(c, re.compile(r)) for c, r in CATEGORIES]

# (nom affiché, regex sur le user-agent). Ordre = priorité.
TOOLS = [
    ("WPScan", r"wpscan"), ("Nuclei", r"nuclei"), ("sqlmap", r"sqlmap"), ("Nikto", r"nikto"),
    ("Nmap", r"nmap"), ("masscan", r"masscan"), ("zgrab", r"zgrab"), ("Gobuster", r"gobuster"),
    ("ffuf", r"fuzz faster|ffuf"), ("dirbuster", r"dirbuster|dirb"), ("Censys", r"censys"),
    ("Shodan", r"shodan"), ("Palo Alto Expanse", r"expanse"), ("InternetMeasurement", r"internet-?measurement"),
    ("Googlebot", r"googlebot"), ("Bingbot", r"bingbot"), ("Autres robots d'indexation", r"bot|crawl|spider"),
    ("curl", r"^curl/"), ("Wget", r"^wget/"), ("python-requests", r"python-requests"),
    ("Python (aiohttp/urllib/httpx)", r"python|aiohttp|httpx"), ("Go-http-client", r"go-http-client"),
    ("Java", r"^java/|apache-httpclient|okhttp"), ("Node.js", r"node-fetch|axios|undici"),
    ("libwww-perl", r"libwww-perl"), ("PHP", r"^php|guzzle"), ("Ruby", r"ruby"),
    ("Navigateur (ou se fait passer pour)", r"mozilla/|opera"),
]
TOOLS = [(t, re.compile(r, re.I)) for t, r in TOOLS]


def classify(path: str) -> str:
    p = path.lower()
    for cat, rx in CATEGORIES:
        if rx.search(p):
            return cat
    return "scan"


def detect_tool(ua: str) -> str:
    if not ua:
        return "Aucun user-agent"
    for name, rx in TOOLS:
        if rx.search(ua):
            return name
    return "Autre"


# ----------------------------------------------------- fausses pages ---
WP_VERSION = "5.8.1"  # vieille version : les scanners adorent
HEADERS = {
    "Server": "Apache/2.4.41 (Ubuntu)",
    "X-Powered-By": "PHP/7.4.3",
}


def page(body: str, status: int = 200, ctype: str = "text/html", extra: dict | None = None) -> web.Response:
    h = dict(HEADERS)
    if extra:
        h.update(extra)
    return web.Response(text=body, status=status, content_type=ctype, charset="UTF-8", headers=h)


HOME = f"""<!DOCTYPE html>
<html lang="fr-FR">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{SITE_NAME} &#8211; Céramique artisanale</title>
<meta name="generator" content="WordPress {WP_VERSION}" />
<link rel='stylesheet' id='twenty-twenty-one-style-css' href='/wp-content/themes/twentytwentyone/style.css?ver=1.4' media='all' />
<link rel="https://api.w.org/" href="/wp-json/" />
<link rel="EditURI" type="application/rsd+xml" title="RSD" href="/xmlrpc.php?rsd" />
<script src='/wp-includes/js/jquery/jquery.min.js?ver=3.6.0' id='jquery-core-js'></script>
<style>body{{font-family:Georgia,serif;max-width:760px;margin:40px auto;padding:0 20px;color:#28303d;background:#d1e4dd}}
h1 a{{color:#28303d;text-decoration:none}}article{{background:#fff;padding:24px;margin:24px 0}}footer{{font-size:13px;margin:40px 0}}</style>
</head>
<body class="home blog wp-embed-responsive">
<header><h1><a href="/">{SITE_NAME}</a></h1><p>Céramique artisanale &amp; ateliers</p></header>
<main>
<article><h2><a href="/?p=12">Nouveaux ateliers de tournage en janvier</a></h2>
<p>Les inscriptions pour les ateliers du samedi matin sont ouvertes. Places limitées à 6 personnes.</p>
<p><small>Publié par <a href="/?author=1">admin</a></small></p></article>
<article><h2><a href="/?p=9">Marché de Noël : on y sera !</a></h2>
<p>Retrouvez nos bols et tasses émaillés au marché de la place centrale.</p></article>
<article><h2><a href="/?p=1">Bonjour tout le monde !</a></h2>
<p>Bienvenue sur WordPress. Ceci est votre premier article.</p></article>
</main>
<footer>Fièrement propulsé par WordPress &middot; <a href="/wp-login.php">Connexion</a></footer>
</body></html>"""


def wp_login_page(error: str = "", user: str = "") -> str:
    err = f'<div id="login_error"><strong>Erreur :</strong> {error}<br /></div>' if error else ""
    return f"""<!DOCTYPE html>
<html lang="fr-FR">
<head>
<meta http-equiv="Content-Type" content="text/html; charset=UTF-8" />
<title>Se connecter &lsaquo; {SITE_NAME} &#8212; WordPress</title>
<meta name='robots' content='max-image-preview:large, noindex, noarchive' />
<link rel='stylesheet' id='login-css' href='/wp-admin/css/login.min.css?ver={WP_VERSION}' media='all' />
<style>body{{background:#f0f0f1;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;font-size:13px}}
#login{{width:320px;margin:8% auto 0}}#login h1 a{{display:block;width:84px;height:84px;margin:0 auto 25px;border-radius:50%;
background:#3c434a;color:#fff;font:bold 44px/84px Georgia,serif;text-align:center;text-decoration:none}}
form{{background:#fff;border:1px solid #c3c4c7;padding:26px 24px;box-shadow:0 1px 3px rgba(0,0,0,.04)}}
label{{display:block;margin-bottom:3px}}input[type=text],input[type=password]{{width:100%;font-size:24px;padding:3px 5px;margin:0 0 16px;box-sizing:border-box;border:1px solid #8c8f94;border-radius:4px}}
.button-primary{{background:#2271b1;border:0;color:#fff;padding:0 12px;min-height:32px;border-radius:3px;float:right;cursor:pointer}}
#login_error{{border-left:4px solid #d63638;background:#fff;padding:12px;margin-bottom:20px;box-shadow:0 1px 1px rgba(0,0,0,.04)}}
#nav,#backtoblog{{padding:0 24px;margin:16px 0 0}}a{{color:#50575e}}</style>
</head>
<body class="login no-js login-action-login wp-core-ui locale-fr-fr">
<div id="login">
<h1><a href="/">W</a></h1>
{err}
<form name="loginform" id="loginform" action="/wp-login.php" method="post">
<p><label for="user_login">Identifiant ou adresse e-mail</label>
<input type="text" name="log" id="user_login" class="input" value="{html.escape(user)}" size="20" autocapitalize="off" autocomplete="username" /></p>
<div class="user-pass-wrap"><label for="user_pass">Mot de passe</label>
<input type="password" name="pwd" id="user_pass" class="input password-input" value="" size="20" autocomplete="current-password" /></div>
<p class="forgetmenot"><input name="rememberme" type="checkbox" id="rememberme" value="forever" /> <label for="rememberme">Se souvenir de moi</label></p>
<p class="submit"><input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="Se connecter" />
<input type="hidden" name="redirect_to" value="/wp-admin/" /><input type="hidden" name="testcookie" value="1" /></p>
<div style="clear:both"></div>
</form>
<p id="nav"><a href="/wp-login.php?action=lostpassword">Mot de passe oublié ?</a></p>
<p id="backtoblog"><a href="/">&larr; Aller sur {SITE_NAME}</a></p>
</div>
</body></html>"""


def pma_page(error: str = "") -> str:
    err = (f'<div class="alert alert-danger" role="alert"><img src="themes/dot.gif" class="icon ic_s_error"> {error}</div>'
           if error else "")
    return f"""<!DOCTYPE HTML>
<html lang='fr' dir='ltr'>
<head>
<meta charset="utf-8"><meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex,nofollow">
<title>phpMyAdmin</title>
<style>body{{font-family:sans-serif;background:#fff;color:#444;font-size:14px}}.container{{width:460px;margin:60px auto}}
h1{{font-weight:normal;text-align:center}}h1 b{{color:#6c78af}}h1 span{{color:#f89c0e}}
fieldset{{border:1px solid #aaa;border-radius:4px;padding:16px;background:#eee}}legend{{font-weight:bold}}
label{{display:inline-block;width:150px}}input[type=text],input[type=password]{{width:220px;margin:6px 0}}
.alert-danger{{background:#f8d7da;border:1px solid #f5c2c7;color:#842029;padding:10px;margin-bottom:12px;border-radius:4px}}
.btn{{margin-top:10px;float:right}}</style>
</head>
<body id="loginform">
<div class="container">
<h1>Bienvenue dans <b>php</b><span>MyAdmin</span></h1>
{err}
<form method="post" id="login_form" action="index.php" name="login_form" class="disableAjax">
<fieldset><legend>Connexion</legend>
<div><label for="input_username">Utilisateur :</label><input type="text" name="pma_username" id="input_username" value="" autocomplete="username"></div>
<div><label for="input_password">Mot de passe :</label><input type="password" name="pma_password" id="input_password" value="" autocomplete="current-password"></div>
<input type="hidden" name="server" value="1"><input type="hidden" name="token" value="{os.urandom(16).hex()}">
<input class="btn" value="Exécuter" type="submit" id="input_go">
<div style="clear:both"></div>
</fieldset></form>
<p style="text-align:center;color:#888;font-size:12px">phpMyAdmin 4.9.5deb2</p>
</div></body></html>"""


def redirect(location: str, status: int = 302) -> web.Response:
    return web.Response(status=status, headers={**HEADERS, "Location": location})


NOT_FOUND = f"""<!DOCTYPE html>
<html lang="fr-FR"><head><meta charset="UTF-8"><title>Page non trouvée &#8211; {SITE_NAME}</title>
<meta name="generator" content="WordPress {WP_VERSION}" /></head>
<body class="error404"><h1>Oups ! Cette page est introuvable.</h1>
<p>Il semble que rien n’ait été trouvé à cet emplacement.</p><p><a href="/">Retour à l'accueil</a></p></body></html>"""

# Faux secrets : valeurs INVENTÉES, aucun service réel derrière.
FAKE_ENV = """APP_NAME=AtelierLumen
APP_ENV=production
APP_KEY=base64:dGhpcy1pcy1hLWhvbmV5cG90LW5vdC1hLXJlYWwta2V5
APP_DEBUG=false
APP_URL=http://localhost

DB_CONNECTION=mysql
DB_HOST=127.0.0.1
DB_PORT=3306
DB_DATABASE=wordpress
DB_USERNAME=wp_admin
DB_PASSWORD=Lumen2021!

MAIL_MAILER=smtp
MAIL_HOST=smtp.example.invalid
MAIL_PORT=587
MAIL_USERNAME=contact@example.invalid
MAIL_PASSWORD=change-me-please

AWS_ACCESS_KEY_ID=AKIAEXAMPLEHONEYPOT00
AWS_SECRET_ACCESS_KEY=honeypot/fake/secret/key/do-not-use/000000
AWS_DEFAULT_REGION=eu-west-3
"""

FAKE_GIT_CONFIG = """[core]
\trepositoryformatversion = 0
\tfilemode = true
\tbare = false
\tlogallrefupdates = true
[remote "origin"]
\turl = https://git.example.invalid/atelier/site-vitrine.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
\tremote = origin
\tmerge = refs/heads/main
"""

WP_USERS_JSON = [{
    "id": 1, "name": "admin", "url": "", "description": "", "link": "/author/admin/", "slug": "admin",
    "avatar_urls": {}, "meta": [], "_links": {},
}]

XMLRPC_FAULT = """<?xml version="1.0" encoding="UTF-8"?>
<methodResponse><fault><value><struct>
<member><name>faultCode</name><value><int>403</int></value></member>
<member><name>faultString</name><value><string>Identifiant ou mot de passe incorrect.</string></value></member>
</struct></value></fault></methodResponse>"""

XMLRPC_METHODS = """<?xml version="1.0" encoding="UTF-8"?>
<methodResponse><params><param><value><array><data>
<value><string>system.multicall</string></value><value><string>system.listMethods</string></value>
<value><string>wp.getUsersBlogs</string></value><value><string>wp.getPosts</string></value>
<value><string>pingback.ping</string></value><value><string>demo.sayHello</string></value>
</data></array></value></param></params></methodResponse>"""

RE_XML_METHOD = re.compile(r"<methodName>\s*([\w.]+)\s*</methodName>", re.I)
RE_XML_STRING = re.compile(r"<(?:string|value)>\s*(?:<string>)?([^<]{0,200})(?:</string>)?\s*</(?:string|value)>", re.I)


# ----------------------------------------------------------- handler ---
def client_ip(request: web.Request) -> str:
    if TRUST_PROXY:
        xff = request.headers.get("X-Forwarded-For", "")
        if xff:
            return xff.split(",")[0].strip()
    return request.remote or "?"


def parse_form(body: str) -> dict:
    try:
        return {k: v[0] for k, v in parse_qs(body, keep_blank_values=True, max_num_fields=50).items()}
    except ValueError:
        return {}


def xmlrpc_creds(body: str) -> tuple[str, list[tuple[str, str]]]:
    """Extrait (méthode, [(user, pass), ...]) d'un appel XML-RPC, sans parseur XML
    (pas de risque XXE : on ne fait que des regex sur 64 Ko max)."""
    m = RE_XML_METHOD.search(body)
    method = m.group(1) if m else "?"
    creds = []
    # wp.getUsersBlogs(user, pass) et system.multicall qui en enchaîne des dizaines
    for block in re.split(r"wp\.getUsersBlogs|wp\.getProfile|wp\.getPosts|metaWeblog\.getUsersBlogs", body)[1:]:
        vals = [html.unescape(v.strip()) for v in RE_XML_STRING.findall(block)[:2]]
        if len(vals) == 2:
            creds.append((vals[0], vals[1]))
    return method, creds[:500]


async def handle(request: web.Request) -> web.StreamResponse:
    t0 = time.monotonic()
    path = request.rel_url.path
    raw_path = request.raw_path
    query = request.rel_url.query_string
    ua = request.headers.get("User-Agent", "")
    body = ""
    if request.method in ("POST", "PUT", "PATCH") and request.can_read_body:
        try:
            raw = await request.content.read(MAX_BODY)
            body = raw.decode("utf-8", errors="replace")
        except Exception:
            body = ""

    ip = client_ip(request)
    ts = now_iso()
    lp = path.lower()
    full = (raw_path or path).lower()
    cat = classify(unquote_plus(full))
    creds: list[tuple[str, str, str]] = []   # (cible, user, pass)
    resp: web.StreamResponse

    # --- WordPress ---
    if lp in ("/", "/index.php") and not query.startswith("author="):
        resp = page(HOME)
        cat = "scan" if lp == "/" else cat
    elif lp == "/wp-login.php":
        if request.method == "POST":
            f = parse_form(body)
            user, pw = f.get("log", ""), f.get("pwd", "")
            if user or pw:
                creds.append(("wordpress", user, pw))
            await asyncio.sleep(random.uniform(0.3, 0.9))   # un vrai WordPress n'est pas instantané
            msg = (f"le mot de passe que vous avez saisi pour l’identifiant <strong>{html.escape(user)}</strong> est incorrect."
                   if user else "le champ de l’identifiant est vide.")
            resp = page(wp_login_page(msg, user))
        else:
            resp = page(wp_login_page())
    elif lp.startswith("/wp-admin"):
        if lp.endswith("admin-ajax.php"):
            resp = page("0", 400, "text/plain")
        else:
            resp = redirect(f"/wp-login.php?redirect_to={quote(lp)}&reauth=1")
    elif lp == "/xmlrpc.php":
        if request.method == "POST":
            method, found = xmlrpc_creds(body)
            creds += [("xmlrpc", u, p) for u, p in found]
            resp = page(XMLRPC_METHODS if method == "system.listMethods" else XMLRPC_FAULT, ctype="text/xml")
        elif "rsd" in query:
            resp = page('<?xml version="1.0"?><rsd version="1.0"><service><engineName>WordPress</engineName>'
                        '<apis><api name="WordPress" blogID="1" preferred="true" apiLink="/xmlrpc.php" /></apis></service></rsd>',
                        ctype="text/xml")
        else:
            resp = page("XML-RPC server accepts POST requests only.", 405, "text/plain")
    elif lp.startswith("/wp-json/wp/v2/users") or query.startswith("rest_route=/wp/v2/users"):
        resp = web.json_response(WP_USERS_JSON, headers=HEADERS)
    elif lp.startswith("/wp-json"):
        resp = web.json_response({"name": SITE_NAME, "description": "Céramique artisanale", "url": "",
                                  "namespaces": ["oembed/1.0", "wp/v2"]}, headers=HEADERS)
    elif query.startswith("author="):
        resp = redirect("/author/admin/", 301)
    elif lp in ("/readme.html", "/wp-includes/version.php"):
        resp = page(f"<html><body><h1>WordPress</h1><p>Version {WP_VERSION}</p></body></html>")
    # --- phpMyAdmin ---
    elif cat == "phpmyadmin" and re.match(r"^/(php-?my-?admin|pma|myadmin|mysql|sqladmin|dbadmin)[^/]*/?(index\.php)?$", lp):
        if request.method == "POST":
            f = parse_form(body)
            user, pw = f.get("pma_username", ""), f.get("pma_password", "")
            if user or pw:
                creds.append(("phpmyadmin", user, pw))
            await asyncio.sleep(random.uniform(0.2, 0.6))
            resp = page(pma_page("mysqli::real_connect(): (HY000/1045): Access denied for user "
                                 f"'{html.escape(user)}'@'localhost' (using password: YES)"))
        else:
            resp = page(pma_page())
    # --- Faux secrets (inventés) ---
    elif lp.endswith("/.env") or lp == "/.env":
        resp = page(FAKE_ENV, ctype="text/plain")
    elif lp == "/.git/config":
        resp = page(FAKE_GIT_CONFIG, ctype="text/plain")
    elif lp == "/.git/head":
        resp = page("ref: refs/heads/main\n", ctype="text/plain")
    elif lp == "/robots.txt":
        resp = page("User-agent: *\nDisallow: /wp-admin/\nAllow: /wp-admin/admin-ajax.php\n", ctype="text/plain")
    elif lp == "/favicon.ico":
        resp = web.Response(status=204, headers=HEADERS)
    else:
        resp = page(NOT_FOUND, 404)

    # Formulaire de connexion « générique » envoyé ailleurs (/admin, /login…)
    if not creds and request.method == "POST" and body and cat in ("admin", "wordpress", "phpmyadmin"):
        f = parse_form(body)
        u = next((f[k] for k in ("username", "user", "login", "email", "log", "pma_username") if k in f), None)
        p = next((f[k] for k in ("password", "pass", "pwd", "passwd", "pma_password") if k in f), None)
        if u is not None or p is not None:
            creds.append((cat, u or "", p or ""))

    ev = {
        "ts": ts, "type": "http", "ip": ip, "method": clip(request.method, 10),
        "path": clip(unquote_plus(raw_path.split("?", 1)[0]) if raw_path else path, 200),
        "query": clip(query, 200) or None, "host": clip(request.headers.get("Host"), 80),
        "ua": clip(ua, 250), "tool": detect_tool(ua), "cat": cat, "status": resp.status,
        "referer": clip(request.headers.get("Referer"), 150),
        "body_len": len(body) or None,
        "body": clip(body, 300) if body and not creds else None,   # extrait pour analyse
        "ms": int((time.monotonic() - t0) * 1000),
    }
    write_event({k: v for k, v in ev.items() if v is not None})
    for target, user, pw in creds:
        write_event({"ts": ts, "type": "login", "ip": ip, "target": target,
                     "username": clip(user, 80), "password": clip(pw, 80), "tool": ev["tool"]})
    log.info("%s %s %s [%s] %s", ip, request.method, ev["path"], cat, ev["tool"])
    return resp


@web.middleware
async def never_crash(request, handler):
    try:
        return await handler(request)
    except Exception as exc:
        log.warning("erreur interne : %s", exc)
        return page("<h1>Internal Server Error</h1>", 500)


def make_app() -> web.Application:
    app = web.Application(middlewares=[never_crash], client_max_size=MAX_BODY,
                          handler_args={"max_field_size": 8190, "max_line_size": 8190})
    app.router.add_route("*", "/{tail:.*}", handle)
    return app


if __name__ == "__main__":
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    write_meta()
    log.info("faux WordPress / phpMyAdmin sur le port %s, journaux dans %s", PORT, DATA_DIR)
    web.run_app(make_app(), host="0.0.0.0", port=PORT, access_log=None, print=None)
