"""
Dashboard temps réel du honeypot web.

- Relit tous les fichiers /data/events-*.jsonl écrits par le piège, puis suit
  le plus récent en continu (comme `tail -f`, rotation quotidienne comprise).
- Géolocalise les IP : base locale GeoLite2 si présente, sinon l'API gratuite
  ip-api.com en mode « batch » (100 IP par requête, 15 requêtes / minute).
  Le cache est gardé dans /state/geo-cache.json : il sert aussi au rapport.
- Pousse chaque requête aux navigateurs via WebSocket.
- DEMO=1 : trafic simulé (IP de documentation RFC 5737) pour filmer sans trafic réel.
"""
import asyncio
import base64
import ipaddress
import json
import logging
import os
import random
import time
from collections import Counter, deque
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import aiohttp
from aiohttp import web

import demo

DATA_DIR = Path(os.getenv("DATA_DIR", "/data"))
STATE_DIR = Path(os.getenv("STATE_DIR", "/state"))
GEO_CACHE = STATE_DIR / "geo-cache.json"
GEOIP_DB = Path(os.getenv("GEOIP_DB", "/geoip/GeoLite2-City.mmdb"))
DEMO = os.getenv("DEMO", "0") == "1"
DEMO_RATE = float(os.getenv("DEMO_RATE", "1.5"))     # visites simulées / seconde
MASK_IPS = os.getenv("MASK_IPS", "1") == "1"
HONEYPOT_LAT = float(os.getenv("HONEYPOT_LAT", "48.8566"))
HONEYPOT_LON = float(os.getenv("HONEYPOT_LON", "2.3522"))
HONEYPOT_LABEL = os.getenv("HONEYPOT_LABEL", "Honeypot · Paris")
TZ = ZoneInfo(os.getenv("TZ_DISPLAY", "Europe/Paris"))
DASH_USER = os.getenv("DASH_USER", "")
DASH_PASS = os.getenv("DASH_PASS", "")
PORT = int(os.getenv("PORT", "8080"))
STATIC = Path(__file__).parent / "static"

logging.basicConfig(level=logging.INFO, format="%(asctime)s [dashboard] %(message)s")
log = logging.getLogger("dashboard")


def is_public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_private or a.is_loopback or a.is_reserved or a.is_link_local or a.is_multicast)


# ---------------------------------------------------------------- géoloc ---
class Geo:
    def __init__(self):
        self.cache: dict[str, dict | None] = {}
        self.pending: deque[str] = deque()
        self.queued: set[str] = set()
        self.dirty = False
        self.reader = None
        self.on_resolved = None              # callback(ip, geo)
        if GEOIP_DB.exists():
            import maxminddb
            self.reader = maxminddb.open_database(str(GEOIP_DB))
            log.info("géoloc : base locale %s", GEOIP_DB)
        else:
            log.info("géoloc : ip-api.com batch (pas de base GeoLite2)")
        try:
            self.cache = json.loads(GEO_CACHE.read_text(encoding="utf-8"))
            log.info("cache géoloc : %d IP", len(self.cache))
        except (OSError, ValueError):
            pass

    def get(self, ip: str):
        """Renvoie la géoloc si connue, None sinon (et met l'IP en file d'attente)."""
        if ip in self.cache:
            return self.cache[ip]
        if not is_public(ip):
            self.cache[ip] = None
            return None
        if self.reader:
            g = self._local(ip)
            self.cache[ip] = g
            self.dirty = True
            return g
        if ip not in self.queued:
            self.queued.add(ip)
            self.pending.append(ip)
        return None

    def known(self, ip: str) -> bool:
        return ip in self.cache

    def _local(self, ip: str):
        r = self.reader.get(ip)
        if not r or "location" not in r:
            return None
        names = r.get("country", {}).get("names", {})
        return {"lat": r["location"]["latitude"], "lon": r["location"]["longitude"],
                "country": names.get("fr") or names.get("en", "?"),
                "cc": r.get("country", {}).get("iso_code", "??"),
                "city": r.get("city", {}).get("names", {}).get("en", "")}

    async def worker(self):
        """Vide la file par paquets de 100 IP, 1 requête toutes les 4,5 s (< 15/min)."""
        http = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10))
        url = "http://ip-api.com/batch?fields=status,query,country,countryCode,city,lat,lon&lang=fr"
        try:
            while True:
                await asyncio.sleep(4.5)
                if not self.pending:
                    continue
                batch = [self.pending.popleft() for _ in range(min(100, len(self.pending)))]
                try:
                    async with http.post(url, json=batch) as resp:
                        data = await resp.json()
                except Exception as exc:
                    log.warning("géoloc indisponible (%s), on réessaiera", exc)
                    self.pending.extendleft(reversed(batch))
                    await asyncio.sleep(30)
                    continue
                for d in data:
                    ip = d.get("query")
                    g = None
                    if d.get("status") == "success":
                        g = {"lat": d["lat"], "lon": d["lon"], "country": d["country"],
                             "cc": d["countryCode"], "city": d.get("city", "")}
                    self.cache[ip] = g
                    self.queued.discard(ip)
                    self.dirty = True
                    if self.on_resolved:
                        self.on_resolved(ip, g)
        finally:
            await http.close()

    async def saver(self):
        while True:
            await asyncio.sleep(60)
            self.save()

    def save(self):
        if not self.dirty or DEMO:
            return
        try:
            tmp = GEO_CACHE.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.cache, ensure_ascii=False), encoding="utf-8")
            tmp.replace(GEO_CACHE)
            self.dirty = False
        except OSError as exc:
            log.warning("cache géoloc non sauvegardé : %s", exc)


# ----------------------------------------------------------------- état ---
CAT_ORDER = ["secrets", "wordpress", "exploit", "shell", "phpmyadmin", "admin", "scan"]


class State:
    def __init__(self):
        self.clients: set[web.WebSocketResponse] = set()
        self.recent: deque[dict] = deque(maxlen=120)
        self.requests = 0
        self.logins = 0
        self.ip_counts: Counter = Counter()
        self.countries: Counter = Counter()
        self.cats: Counter = Counter()
        self.paths: Counter = Counter()
        self.path_cat: dict[str, str] = {}
        self.tools: Counter = Counter()
        self.creds: Counter = Counter()
        self.passwords: Counter = Counter()
        self.hours = [0] * 24
        self.first_ts: str | None = None
        self.dirty = True

    def stats(self) -> dict:
        return {
            "requests": self.requests, "logins": self.logins,
            "unique_ips": len(self.ip_counts),
            "n_countries": len(self.countries),
            "countries": self.countries.most_common(8),
            "cats": [(c, self.cats.get(c, 0)) for c in CAT_ORDER],
            "paths": [(p, n, self.path_cat.get(p, "scan")) for p, n in self.paths.most_common(9)],
            "tools": self.tools.most_common(7),
            "creds": self.creds.most_common(7),
            "passwords": self.passwords.most_common(7),
            "hours": self.hours,
            "since": self.first_ts,
        }


state = State()
geo = Geo()


def on_resolved(ip: str, g):
    if g and state.ip_counts.get(ip):
        state.countries[f'{g["cc"]}|{g["country"]}'] += state.ip_counts[ip]
        state.dirty = True


geo.on_resolved = on_resolved


def mask(ip: str) -> str:
    if not MASK_IPS:
        return ip
    if ":" in ip:
        return ":".join(ip.split(":")[:3]) + ":xxxx"
    parts = ip.split(".")
    return ".".join(parts[:3] + ["x"]) if len(parts) == 4 else ip


async def process_event(ev: dict, geo_override: dict | None = None, live: bool = True) -> None:
    t = ev.get("type")
    if t not in ("http", "login"):
        return
    ip = ev.get("ip", "")
    if geo_override is not None:
        geo.cache[ip] = geo_override
    g = geo.get(ip)
    known = geo.known(ip)
    if state.first_ts is None:
        state.first_ts = ev.get("ts")
    if t == "http":
        state.requests += 1
        state.ip_counts[ip] += 1
        if known and g:
            state.countries[f'{g["cc"]}|{g["country"]}'] += 1
        state.cats[ev.get("cat", "scan")] += 1
        pk = ev.get("path", "?")[:70]
        state.paths[pk] += 1
        if pk not in state.path_cat and len(state.path_cat) < 50000:
            state.path_cat[pk] = ev.get("cat", "scan")
        state.tools[ev.get("tool", "Autre")] += 1
        try:
            h = datetime.fromisoformat(ev["ts"]).astimezone(TZ).hour
            state.hours[h] += 1
        except (KeyError, ValueError):
            pass
    else:
        state.logins += 1
        u, p = ev.get("username", ""), ev.get("password", "")
        state.creds[f"{u}:{p}"[:60]] += 1
        state.passwords[p[:40]] += 1
    state.dirty = True

    out = {"ts": ev.get("ts"), "type": t, "ip": mask(ip), "geo": g if known or geo_override else None}
    if t == "http":
        out.update(method=ev.get("method"), path=(ev.get("path") or "")[:90], cat=ev.get("cat"),
                   tool=ev.get("tool"), status=ev.get("status"))
    else:
        out.update(target=ev.get("target"), username=(ev.get("username") or "")[:40],
                   password=(ev.get("password") or "")[:40])
    state.recent.append(out)
    if live and state.clients:
        await broadcast({"event": out})


async def broadcast(obj: dict) -> None:
    msg = json.dumps(obj, ensure_ascii=False)
    dead = []
    for ws in state.clients:
        try:
            await ws.send_str(msg)
        except Exception:
            dead.append(ws)
    for ws in dead:
        state.clients.discard(ws)


async def stats_pusher() -> None:
    """Les stats partent au plus une fois par seconde (sinon trop lourd en rafale)."""
    while True:
        await asyncio.sleep(1)
        if state.dirty and state.clients:
            state.dirty = False
            await broadcast({"stats": state.stats()})


def event_files() -> list[Path]:
    return sorted(DATA_DIR.glob("events-*.jsonl"))


async def read_from(path: Path, pos: int, live: bool) -> int:
    with path.open("r", encoding="utf-8", errors="replace") as f:
        f.seek(pos)
        n = 0
        while True:
            line = f.readline()
            if not line or not line.endswith("\n"):
                break  # fin, ou ligne pas encore finie : on la relira
            pos += len(line.encode("utf-8"))
            try:
                await process_event(json.loads(line), live=live)
            except (json.JSONDecodeError, AttributeError):
                pass
            n += 1
            if n % 5000 == 0:
                await asyncio.sleep(0)   # laisse respirer le serveur pendant la relecture
    return pos


async def tail_events() -> None:
    """Relit tout l'historique puis suit le fichier du jour."""
    while not event_files():
        await asyncio.sleep(2)
    files = event_files()
    for p in files[:-1]:
        await read_from(p, 0, live=False)
    current = files[-1]
    pos = await read_from(current, 0, live=False)
    log.info("historique relu : %d requêtes, %d mots de passe", state.requests, state.logins)
    while True:
        await asyncio.sleep(0.5)
        try:
            size = current.stat().st_size
            if size > pos:
                pos = await read_from(current, pos, live=True)
            newest = event_files()[-1]
            if newest != current:   # minuit UTC : nouveau fichier
                pos = await read_from(current, pos, live=True)
                current, pos = newest, 0
        except (OSError, IndexError):
            await asyncio.sleep(2)


async def demo_loop() -> None:
    log.info("MODE DÉMO actif (%.1f visites/s)", DEMO_RATE)
    # Un peu d'historique pour que l'écran ne démarre pas vide.
    hist = []
    for _ in range(260):
        _, g, evs = demo.burst(demo.past_ts(24))
        hist += [(e, g) for e in evs]
    for e, g in sorted(hist, key=lambda x: x[0]["ts"]):
        await process_event(e, g, live=False)
    while True:
        _, g, evs = demo.burst()
        for e in evs:
            await process_event(e, g)
            await asyncio.sleep(random.uniform(0.05, 0.35))
        await asyncio.sleep(random.expovariate(DEMO_RATE))


# ----------------------------------------------------------------- web ---
@web.middleware
async def secure(request, handler):
    if DASH_USER and DASH_PASS:
        expected = "Basic " + base64.b64encode(f"{DASH_USER}:{DASH_PASS}".encode()).decode()
        if request.headers.get("Authorization") != expected:
            return web.Response(status=401, headers={"WWW-Authenticate": 'Basic realm="dashboard"'})
    resp = await handler(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Content-Security-Policy",
                            "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
                            "font-src https://fonts.gstatic.com; connect-src 'self' ws: wss:; img-src 'self' data:")
    return resp


async def index(_):
    return web.FileResponse(STATIC / "index.html")


async def config(_):
    return web.json_response({"demo": DEMO, "lat": HONEYPOT_LAT, "lon": HONEYPOT_LON, "label": HONEYPOT_LABEL})


async def ws_handler(request):
    ws = web.WebSocketResponse(heartbeat=30)
    await ws.prepare(request)
    await ws.send_str(json.dumps({"history": list(state.recent)[-70:], "stats": state.stats()}, ensure_ascii=False))
    state.clients.add(ws)
    try:
        async for _ in ws:
            pass
    finally:
        state.clients.discard(ws)
    return ws


async def on_startup(app):
    tasks = [stats_pusher()]
    if DEMO:
        tasks.append(demo_loop())
    else:
        tasks += [tail_events(), geo.saver()]
        if not geo.reader:
            tasks.append(geo.worker())
    app["tasks"] = [asyncio.create_task(t) for t in tasks]


async def on_cleanup(app):
    for t in app["tasks"]:
        t.cancel()
    geo.save()


def make_app() -> web.Application:
    app = web.Application(middlewares=[secure])
    app.router.add_get("/", index)
    app.router.add_get("/config", config)
    app.router.add_get("/ws", ws_handler)
    app.router.add_static("/static", STATIC)
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    return app


if __name__ == "__main__":
    web.run_app(make_app(), host="0.0.0.0", port=PORT, access_log=None)
