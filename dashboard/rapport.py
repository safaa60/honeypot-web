"""
Rapport « J'ai laissé un serveur ouvert 30 jours ».

Lit tous les journaux du piège (events-AAAA-MM-JJ.jsonl) et produit, dans --out :
  rapport.html        une page autonome (graphiques inclus) à ouvrir / capturer
  chiffres.json       tous les chiffres clés (pour écrire le post)
  *.csv               les tableaux détaillés (pays, heures, jours, URL, outils,
                      mots de passe…) à ouvrir dans Excel / LibreOffice

Exemples :
  python rapport.py --data /data --geo-cache /state/geo-cache.json --out ./sortie
  python rapport.py --demo --out ./sortie-demo      # 30 jours SIMULÉS pour voir le rendu

Aucune dépendance hors Python standard (maxminddb seulement si --geoip).
Les IP sont masquées dans tout ce qui est produit (dernier octet = x).
"""
import argparse
import csv
import html
import ipaddress
import json
import random
import sys
import tempfile
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

CAT_LABELS = {
    "secrets": ("Fichiers secrets (.env, .git, sauvegardes)", "#ff3b5c"),
    "wordpress": ("WordPress (connexion, xmlrpc, utilisateurs)", "#4f8cff"),
    "exploit": ("Exploits de failles connues (CVE)", "#ff8a00"),
    "shell": ("Webshells / portes dérobées", "#c45bff"),
    "phpmyadmin": ("phpMyAdmin / bases de données", "#ffd23f"),
    "admin": ("Pages d'administration", "#2bd9c4"),
    "scan": ("Repérage / exploration", "#7a8aa6"),
}
JOURS = ["lun", "mar", "mer", "jeu", "ven", "sam", "dim"]


def mask(ip: str) -> str:
    if ":" in ip:
        return ":".join(ip.split(":")[:3]) + ":xxxx"
    p = ip.split(".")
    return ".".join(p[:3] + ["x"]) if len(p) == 4 else ip


def is_public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_private or a.is_loopback or a.is_reserved or a.is_link_local)


# ------------------------------------------------------------- données ---
def load_events(data: Path):
    for f in sorted(data.glob("events-*.jsonl")):
        with f.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue


def resolve_missing(ips: list[str], cache: dict) -> None:
    """Complète la géoloc via ip-api.com/batch (100 IP / requête, max 15 / minute)."""
    import time
    todo = [ip for ip in ips if ip not in cache and is_public(ip)]
    print(f"géoloc de {len(todo)} IP via ip-api.com…", file=sys.stderr)
    for i in range(0, len(todo), 100):
        batch = todo[i:i + 100]
        req = urllib.request.Request(
            "http://ip-api.com/batch?fields=status,query,country,countryCode,city,lat,lon&lang=fr",
            data=json.dumps(batch).encode(), headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                for d in json.load(r):
                    cache[d["query"]] = ({"lat": d["lat"], "lon": d["lon"], "country": d["country"],
                                          "cc": d["countryCode"], "city": d.get("city", "")}
                                         if d.get("status") == "success" else None)
        except Exception as exc:
            print(f"  échec ({exc}), on continue sans", file=sys.stderr)
            break
        time.sleep(4.5)


def analyse(events, geo: dict, tz: ZoneInfo, first_start: str | None) -> dict:
    req = logins = 0
    ip_req, ip_cc = Counter(), {}
    countries, countries_ip = Counter(), Counter()
    cats, paths, tools, uas, methods = Counter(), Counter(), Counter(), Counter(), Counter()
    days, hours = Counter(), Counter()
    heat = defaultdict(int)                      # (jour semaine, heure) -> n
    users, pwds, couples, targets = Counter(), Counter(), Counter(), Counter()
    first = last = None
    ips_by_cc = defaultdict(set)
    env_ips = set()
    longest_pw = ""

    for e in events:
        ts = e.get("ts")
        try:
            t = datetime.fromisoformat(ts).astimezone(tz)
        except (TypeError, ValueError):
            continue
        first = t if first is None or t < first else first
        last = t if last is None or t > last else last
        ip = e.get("ip", "?")
        g = geo.get(ip)
        cc = f'{g["cc"]}|{g["country"]}' if g else "??|Inconnu"
        if e.get("type") == "http":
            req += 1
            ip_req[ip] += 1
            countries[cc] += 1
            ips_by_cc[cc].add(ip)
            c = e.get("cat", "scan")
            cats[c] += 1
            paths[(e.get("path") or "?")[:120]] += 1
            tools[e.get("tool", "Autre")] += 1
            uas[(e.get("ua") or "(aucun)")[:200]] += 1
            methods[e.get("method", "?")] += 1
            days[t.date().isoformat()] += 1
            hours[t.hour] += 1
            heat[(t.weekday(), t.hour)] += 1
            if c == "secrets" and "env" in (e.get("path") or ""):
                env_ips.add(ip)
        elif e.get("type") == "login":
            logins += 1
            u, p = e.get("username", ""), e.get("password", "")
            users[u] += 1
            pwds[p] += 1
            couples[f"{u} / {p}"] += 1
            targets[e.get("target", "?")] += 1
            if len(p) > len(longest_pw) and len(p) < 60:
                longest_pw = p

    for cc, s in ips_by_cc.items():
        countries_ip[cc] = len(s)
    if not req:
        return {}

    # Tous les jours de la période, même vides
    d0, d1 = first.date(), last.date()
    all_days = [(d0 + timedelta(days=i)).isoformat() for i in range((d1 - d0).days + 1)]
    first_bot_min = None
    if first_start:
        try:
            fs = datetime.fromisoformat(first_start).astimezone(tz)
            first_bot_min = max(0, round((first - fs).total_seconds() / 60, 1))
        except ValueError:
            pass
    busiest_day = max(days.items(), key=lambda x: x[1])
    busiest_hour = max(hours.items(), key=lambda x: x[1])
    top_ip, top_ip_n = ip_req.most_common(1)[0]
    noua = tools.get("Aucun user-agent", 0)
    known_cc = [k for k in countries if not k.startswith("??")]

    return {
        "periode": {"debut": first.isoformat(timespec="minutes"), "fin": last.isoformat(timespec="minutes"),
                    "jours": len(all_days), "fuseau": str(tz)},
        "totaux": {"requetes": req, "ip_uniques": len(ip_req), "pays": len(known_cc),
                   "mots_de_passe_testes": logins, "mots_de_passe_differents": len(pwds),
                   "urls_differentes": len(paths), "requetes_par_jour": round(req / len(all_days), 1)},
        "faits": {
            "premier_bot_apres_minutes": first_bot_min,
            "jour_le_plus_charge": {"jour": busiest_day[0], "requetes": busiest_day[1]},
            "heure_la_plus_chargee": {"heure": busiest_hour[0], "requetes": busiest_hour[1]},
            "ip_la_plus_active": {"ip": mask(top_ip), "requetes": top_ip_n,
                                  "pays": (geo.get(top_ip) or {}).get("country", "Inconnu")},
            "ip_ayant_cherche_un_env": len(env_ips),
            "part_sans_user_agent_pct": round(100 * noua / req, 1),
            "mot_de_passe_le_plus_long": longest_pw,
        },
        "categories": [(c, n) for c, n in cats.most_common()],
        "pays_requetes": countries.most_common(),
        "pays_ip": countries_ip.most_common(),
        "urls": paths.most_common(200),
        "outils": tools.most_common(),
        "user_agents": uas.most_common(100),
        "methodes": methods.most_common(),
        "jours": [(d, days.get(d, 0)) for d in all_days],
        "heures": [(h, hours.get(h, 0)) for h in range(24)],
        "heatmap": [[heat.get((wd, h), 0) for h in range(24)] for wd in range(7)],
        "identifiants": users.most_common(100),
        "mots_de_passe": pwds.most_common(200),
        "couples": couples.most_common(100),
        "cibles_login": targets.most_common(),
    }


# ------------------------------------------------------------ sorties ---
def write_csvs(r: dict, out: Path) -> None:
    def w(name, header, rows):
        with (out / name).open("w", newline="", encoding="utf-8-sig") as f:   # BOM : Excel lit les accents
            cw = csv.writer(f, delimiter=";")
            cw.writerow(header)
            cw.writerows(rows)
    w("pays.csv", ["code", "pays", "requetes", "ip_uniques"],
      [(k.split("|")[0], k.split("|")[1], n, dict(r["pays_ip"]).get(k, 0)) for k, n in r["pays_requetes"]])
    w("jours.csv", ["jour", "requetes"], r["jours"])
    w("heures.csv", ["heure", "requetes"], r["heures"])
    w("jour-x-heure.csv", ["jour"] + [f"{h}h" for h in range(24)], [[JOURS[i]] + row for i, row in enumerate(r["heatmap"])])
    w("categories.csv", ["categorie", "libelle", "requetes"], [(c, CAT_LABELS.get(c, (c,))[0], n) for c, n in r["categories"]])
    w("urls.csv", ["url", "requetes"], r["urls"])
    w("outils.csv", ["outil", "requetes"], r["outils"])
    w("user-agents.csv", ["user_agent", "requetes"], r["user_agents"])
    w("identifiants.csv", ["identifiant", "tentatives"], r["identifiants"])
    w("mots-de-passe.csv", ["mot_de_passe", "tentatives"], r["mots_de_passe"])
    w("couples.csv", ["identifiant / mot de passe", "tentatives"], r["couples"])


def esc(s) -> str:
    return html.escape(str(s))


def fmt(n) -> str:
    return f"{n:,}".replace(",", " ")


def flag(cc: str) -> str:
    if len(cc) != 2 or cc == "??":
        return "🏴"
    return "".join(chr(0x1F1A5 + ord(c)) for c in cc.upper())


def hbars(rows, color="#ff3b5c", label=lambda k: k, colorf=None, maxn=None, prefix=lambda k: "") -> str:
    maxn = maxn or max([n for _, n in rows] + [1])
    out = []
    for k, n in rows:
        c = colorf(k) if colorf else color
        out.append(f'<div class="hb"><div class="hb-l">{prefix(k)}{esc(label(k))}</div>'
                   f'<div class="hb-t"><div class="hb-b" style="width:{100 * n / maxn:.1f}%;background:{c}"></div></div>'
                   f'<div class="hb-n">{fmt(n)}</div></div>')
    return "\n".join(out)


def svg_days(rows) -> str:
    W, H, pad = 1000, 220, 50
    n = len(rows)
    mx = max([v for _, v in rows] + [1])
    bw = (W - pad) / max(n, 1)
    bars = []
    for i, (d, v) in enumerate(rows):
        h = (H - 40) * v / mx
        x = pad + i * bw
        bars.append(f'<rect x="{x + 1:.1f}" y="{H - 20 - h:.1f}" width="{max(bw - 2, 1):.1f}" height="{h:.1f}" rx="2" fill="url(#g)"><title>{d} : {v} requêtes</title></rect>')
        if n <= 31 and (i % max(1, n // 10) == 0 or i == n - 1):
            bars.append(f'<text x="{x + bw / 2:.1f}" y="{H - 4}" text-anchor="middle">{d[8:10]}/{d[5:7]}</text>')
    grid = "".join(f'<line x1="{pad}" x2="{W}" y1="{H - 20 - (H - 40) * f:.1f}" y2="{H - 20 - (H - 40) * f:.1f}" class="gl"/>'
                   f'<text x="{pad - 4}" y="{H - 16 - (H - 40) * f:.1f}" text-anchor="end">{fmt(round(mx * f))}</text>'
                   for f in (0.5, 1))
    return (f'<svg viewBox="0 0 {W} {H}" class="chart"><defs><linearGradient id="g" x1="0" y1="1" x2="0" y2="0">'
            f'<stop offset="0" stop-color="#ff3b5c"/><stop offset="1" stop-color="#ffb020"/></linearGradient></defs>'
            f'{grid}{"".join(bars)}</svg>')


def heatmap(m) -> str:
    mx = max([max(r) for r in m] + [1])
    cells = ['<div class="hm-h"></div>'] + [f'<div class="hm-h">{h if h % 3 == 0 else ""}</div>' for h in range(24)]
    for wd, row in enumerate(m):
        cells.append(f'<div class="hm-d">{JOURS[wd]}</div>')
        for h, v in enumerate(row):
            a = 0.06 + 0.94 * (v / mx) ** 0.8
            cells.append(f'<div class="hm-c" style="background:rgba(255,59,92,{a:.2f})" title="{JOURS[wd]} {h}h : {v}"></div>')
    return f'<div class="hm">{"".join(cells)}</div>'


def render_html(r: dict, demo: bool, title: str) -> str:
    t, f = r["totaux"], r["faits"]
    deb = datetime.fromisoformat(r["periode"]["debut"])
    fin = datetime.fromisoformat(r["periode"]["fin"])
    cats = hbars(r["categories"], label=lambda c: CAT_LABELS.get(c, (c,))[0],
                 colorf=lambda c: CAT_LABELS.get(c, ("", "#888"))[1])
    pays = hbars([(k, n) for k, n in r["pays_requetes"][:12]], label=lambda k: k.split("|")[1],
                 prefix=lambda k: flag(k.split("|")[0]) + " ")
    urls = hbars(r["urls"][:14], color="#4f8cff")
    tools = hbars(r["outils"][:10], color="#2bd9c4")
    pw = hbars(r["mots_de_passe"][:12], color="#2bff88", label=lambda k: k or "(vide)")
    us = hbars(r["identifiants"][:8], color="#ffb020", label=lambda k: k or "(vide)")
    first_bot = (f"{f['premier_bot_apres_minutes']:g} min" if f["premier_bot_apres_minutes"] is not None else "?")
    banner = ('<div class="demo">DONNÉES SIMULÉES · aperçu du rendu, pas de vraies attaques</div>' if demo else "")
    env_share = (round(100 * dict(r["categories"]).get("secrets", 0) / t["requetes"]) if t["requetes"] else 0)
    return f"""<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title>
<style>
:root{{--bg:#05070d;--panel:#0b101b;--line:#1b2436;--text:#d7e0ee;--muted:#6b7a93}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 "JetBrains Mono",ui-monospace,Menlo,Consolas,monospace}}
.wrap{{max-width:1100px;margin:0 auto;padding:40px 28px 60px}}
.demo{{background:#3a2a05;color:#ffb020;border:1px solid #5c4a1d;padding:8px 14px;border-radius:6px;margin-bottom:24px;text-align:center;font-weight:700}}
.kicker{{color:#ff3b5c;letter-spacing:.2em;font-size:12px;text-transform:uppercase}}
h1{{font-size:40px;line-height:1.1;margin:8px 0 6px;color:#fff}}
.sub{{color:var(--muted);margin-bottom:30px}}
.kpis{{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin-bottom:14px}}
.kpi{{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:16px}}
.kpi b{{display:block;font-size:30px;color:#fff;font-variant-numeric:tabular-nums}}.kpi span{{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.08em}}
.facts{{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-bottom:28px}}
.fact{{border-left:3px solid #ff3b5c;background:var(--panel);padding:12px 14px;border-radius:0 8px 8px 0}}
.fact b{{color:#fff}}.fact small{{display:block;color:var(--muted)}}
.grid{{display:grid;grid-template-columns:1fr 1fr;gap:16px}}
.card{{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:18px 18px 14px;margin-bottom:16px;min-width:0}}
h2{{font-size:12px;letter-spacing:.16em;text-transform:uppercase;color:var(--muted);margin:0 0 12px}}
.hb{{display:grid;grid-template-columns:minmax(0,1.7fr) 1fr 64px;gap:10px;align-items:center;margin:5px 0}}
.hb-l{{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}}.hb-t{{background:#0f1726;height:12px;border-radius:2px}}
.hb-b{{height:100%;border-radius:2px;min-width:2px}}.hb-n{{text-align:right;color:var(--muted);font-variant-numeric:tabular-nums}}
.chart{{width:100%;height:auto}}.chart text{{fill:var(--muted);font-size:11px;font-family:inherit}}.gl{{stroke:var(--line)}}
.hm{{display:grid;grid-template-columns:38px repeat(24,1fr);gap:3px}}.hm-c{{height:22px;border-radius:2px}}
.hm-h,.hm-d{{color:var(--muted);font-size:11px}}.hm-h{{text-align:center}}
.foot{{color:var(--muted);font-size:12px;margin-top:20px;border-top:1px solid var(--line);padding-top:14px}}
@media(max-width:800px){{.kpis{{grid-template-columns:repeat(2,1fr)}}.facts,.grid{{grid-template-columns:1fr}}h1{{font-size:28px}}}}
</style></head><body><div class="wrap">
{banner}
<div class="kicker">Honeypot web · rapport</div>
<h1>{esc(title)}</h1>
<div class="sub">Du {deb:%d/%m/%Y} au {fin:%d/%m/%Y} · {r["periode"]["jours"]} jours · un faux WordPress laissé ouvert sur Internet, sans aucune publicité</div>

<div class="kpis">
<div class="kpi"><b>{fmt(t["requetes"])}</b><span>requêtes</span></div>
<div class="kpi"><b>{fmt(t["ip_uniques"])}</b><span>adresses IP</span></div>
<div class="kpi"><b>{fmt(t["pays"])}</b><span>pays</span></div>
<div class="kpi"><b>{fmt(t["mots_de_passe_testes"])}</b><span>mots de passe testés</span></div>
<div class="kpi"><b>{fmt(t["requetes_par_jour"])}</b><span>requêtes / jour</span></div>
</div>
<div class="facts">
<div class="fact"><b>Premier bot après {first_bot}</b><small>entre la mise en ligne et la première requête</small></div>
<div class="fact"><b>{env_share} % des requêtes</b><small>cherchent des secrets (.env, .git, sauvegardes)</small></div>
<div class="fact"><b>« {esc(r["mots_de_passe"][0][0] if r["mots_de_passe"] else "?")} »</b><small>le mot de passe le plus essayé</small></div>
<div class="fact"><b>{fmt(f["ip_la_plus_active"]["requetes"])} requêtes</b><small>pour l'IP la plus acharnée ({esc(f["ip_la_plus_active"]["ip"])}, {esc(f["ip_la_plus_active"]["pays"])})</small></div>
<div class="fact"><b>{f["heure_la_plus_chargee"]["heure"]} h</b><small>l'heure la plus chargée ({esc(r["periode"]["fuseau"])})</small></div>
<div class="fact"><b>{fmt(t["urls_differentes"])} URL différentes</b><small>testées sur un site qui n'a que 3 articles</small></div>
</div>

<div class="card"><h2>Requêtes par jour</h2>{svg_days(r["jours"])}</div>
<div class="grid">
<div class="card"><h2>Ce qu'ils cherchent</h2>{cats}</div>
<div class="card"><h2>Pays d'origine (requêtes)</h2>{pays}</div>
</div>
<div class="card"><h2>Quand ils attaquent (jour × heure)</h2>{heatmap(r["heatmap"])}</div>
<div class="grid">
<div class="card"><h2>URL les plus testées</h2>{urls}</div>
<div class="card"><h2>Outils utilisés (user-agent)</h2>{tools}</div>
</div>
<div class="grid">
<div class="card"><h2>Mots de passe les plus testés</h2>{pw}</div>
<div class="card"><h2>Identifiants les plus testés</h2>{us}</div>
</div>
<div class="foot">Honeypot basse interaction : faux site statique, rien n'est exécuté, les « secrets » servis sont inventés.
IP masquées. Aucune contre-attaque : la plupart de ces machines sont elles-mêmes compromises.
Géolocalisation approximative (ip-api.com / GeoLite2). Généré le {datetime.now():%d/%m/%Y à %H:%M}.</div>
</div></body></html>"""


# --------------------------------------------------------------- démo ---
def make_demo(days: int, tmp: Path) -> tuple[Path, dict, str]:
    sys.path.insert(0, str(Path(__file__).parent))
    import demo
    random.seed(42)
    end = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    start = end - timedelta(days=days)
    geo: dict = {}
    by_day = defaultdict(list)
    for d in range(days):
        n = int(random.uniform(90, 160) * (1 + d / days))      # le site est découvert peu à peu
        if random.random() < 0.12:
            n *= 3                                               # journée de scan massif
        for _ in range(n):
            t = start + timedelta(days=d, seconds=random.uniform(0, 86400))
            for _k in range(20):
                if random.random() < demo.HOUR_WEIGHTS[t.hour] / 13:
                    break
                t = start + timedelta(days=d, seconds=random.uniform(0, 86400))
            ip, g, evs = demo.burst(t.isoformat(timespec="seconds"))
            geo[ip] = g
            for e in evs:
                by_day[e["ts"][:10]].append(e)
    for day, evs in by_day.items():
        evs.sort(key=lambda e: e["ts"])
        with (tmp / f"events-{day}.jsonl").open("w", encoding="utf-8") as f:
            for e in evs:
                f.write(json.dumps(e, ensure_ascii=False) + "\n")
    first = (start - timedelta(minutes=7)).isoformat(timespec="seconds")
    return tmp, geo, first


# --------------------------------------------------------------- main ---
def main():
    ap = argparse.ArgumentParser(description="Rapport du honeypot web")
    ap.add_argument("--data", default="/data", help="dossier des events-*.jsonl")
    ap.add_argument("--geo-cache", default="/state/geo-cache.json", help="cache de géoloc du dashboard")
    ap.add_argument("--geoip", default="/geoip/GeoLite2-City.mmdb", help="base GeoLite2 (facultatif)")
    ap.add_argument("--resolve", action="store_true", help="compléter la géoloc manquante via ip-api.com")
    ap.add_argument("--out", default="./rapport-sortie")
    ap.add_argument("--tz", default="Europe/Paris")
    ap.add_argument("--title", default="J'ai laissé un faux site WordPress ouvert sur Internet")
    ap.add_argument("--demo", action="store_true", help="générer 30 jours de données SIMULÉES")
    ap.add_argument("--days", type=int, default=30, help="durée de la démo")
    a = ap.parse_args()

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    tz = ZoneInfo(a.tz)
    first_start = None
    if a.demo:
        data, geo, first_start = make_demo(a.days, Path(tempfile.mkdtemp()))
        a.title = f"J'ai laissé un faux site WordPress ouvert {a.days} jours"
    else:
        data = Path(a.data)
        geo = {}
        try:
            geo = json.loads(Path(a.geo_cache).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            print("pas de cache de géoloc, les pays seront « Inconnu » (option --geoip ou --resolve)", file=sys.stderr)
        meta = data / "meta.json"
        if meta.exists():
            first_start = json.loads(meta.read_text(encoding="utf-8")).get("first_start")

    events = list(load_events(data))
    if not events:
        sys.exit(f"aucun événement trouvé dans {data}")
    ips = sorted({e.get("ip", "") for e in events})
    if not a.demo and Path(a.geoip).exists():
        import maxminddb
        rd = maxminddb.open_database(a.geoip)
        for ip in ips:
            if ip not in geo or geo[ip] is None:
                rec = rd.get(ip) if is_public(ip) else None
                if rec and "location" in rec:
                    nm = rec.get("country", {}).get("names", {})
                    geo[ip] = {"lat": rec["location"]["latitude"], "lon": rec["location"]["longitude"],
                               "country": nm.get("fr") or nm.get("en", "?"), "cc": rec.get("country", {}).get("iso_code", "??")}
    if a.resolve and not a.demo:
        resolve_missing(ips, geo)

    r = analyse(events, geo, tz, first_start)
    if not r:
        sys.exit("aucune requête HTTP dans les journaux")
    r["demo"] = a.demo
    if a.demo:
        a.title = f"J'ai laissé un faux site WordPress ouvert {r['periode']['jours']} jours"
    write_csvs(r, out)
    summary = {k: r[k] for k in ("periode", "totaux", "faits", "demo")}
    summary.update(top_pays=r["pays_requetes"][:10], top_urls=r["urls"][:20], top_outils=r["outils"][:10],
                   top_mots_de_passe=r["mots_de_passe"][:20], top_identifiants=r["identifiants"][:10],
                   categories=r["categories"], cibles_login=r["cibles_login"])
    (out / "chiffres.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    (out / "rapport.html").write_text(render_html(r, a.demo, a.title), encoding="utf-8")
    t = r["totaux"]
    print(f"OK : {t['requetes']} requêtes, {t['ip_uniques']} IP, {t['pays']} pays, "
          f"{t['mots_de_passe_testes']} mots de passe sur {r['periode']['jours']} jours -> {out}/rapport.html")


if __name__ == "__main__":
    main()
