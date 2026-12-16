// Dashboard live du honeypot web. Toutes les données viennent d'attaquants :
// on n'utilise JAMAIS innerHTML avec elles (risque XSS), seulement textContent.
(async function () {
  const CATS = {
    secrets:    { label: "Fichiers secrets (.env, .git)", color: "#ff3b5c" },
    wordpress:  { label: "WordPress (login, xmlrpc)",     color: "#4f8cff" },
    exploit:    { label: "Exploits de failles connues",   color: "#ff8a00" },
    shell:      { label: "Webshells / portes dérobées",   color: "#c45bff" },
    phpmyadmin: { label: "phpMyAdmin / bases de données", color: "#ffd23f" },
    admin:      { label: "Pages d'admin",                 color: "#2bd9c4" },
    scan:       { label: "Repérage / exploration",        color: "#7a8aa6" },
    login:      { label: "Mot de passe tenté",            color: "#2bff88" },
  };
  // HP_DEMO : version statique (GitHub Pages) qui simule le trafic dans le navigateur.
  const STATIC_DEMO = window.HP_DEMO || null;
  const BASE = STATIC_DEMO ? "" : "/static/";
  const cfg = STATIC_DEMO ? STATIC_DEMO.config : await fetch("/config").then(r => r.json());
  if (cfg.demo) document.getElementById("demo-badge").classList.remove("hidden");

  const $ = id => document.getElementById(id);
  const el = (tag, cls, txt) => { const e = document.createElement(tag); if (cls) e.className = cls; if (txt != null) e.textContent = txt; return e; };
  const fmt = n => Number(n).toLocaleString("fr-FR");
  const flag = cc => (cc && cc.length === 2 && cc !== "??")
    ? String.fromCodePoint(...[...cc.toUpperCase()].map(c => 0x1f1a5 + c.charCodeAt(0))) : "🏴";

  // Légende
  for (const k of ["secrets", "wordpress", "exploit", "shell", "phpmyadmin", "login"]) {
    const d = el("div"); const i = el("i"); i.style.background = CATS[k].color;
    d.append(i, document.createTextNode(CATS[k].label)); $("legend").append(d);
  }

  // ---- carte --------------------------------------------------------------
  const map = L.map("map", { zoomControl: false, attributionControl: false, zoomSnap: 0.1, minZoom: 1, maxZoom: 6 });
  const fit = () => { map.invalidateSize(); map.fitBounds([[-50, -160], [75, 175]], { padding: [6, 6] }); };
  fit(); window.addEventListener("resize", fit);
  const topo = await fetch(BASE + "vendor/countries-50m.json").then(r => r.json());
  const world = topojson.feature(topo, topo.objects.countries);
  world.features = world.features.filter(f => f.id !== "010"); // sans l'Antarctique
  const unwrap = ring => { for (let i = 1; i < ring.length; i++) {
    const d = ring[i][0] - ring[i - 1][0];
    if (d > 180) ring[i][0] -= 360; else if (d < -180) ring[i][0] += 360; } };
  for (const f of world.features) {
    const g = f.geometry; if (!g) continue;
    const polys = g.type === "Polygon" ? [g.coordinates] : g.type === "MultiPolygon" ? g.coordinates : [];
    polys.forEach(p => p.forEach(unwrap));
  }
  L.geoJSON(world, { style: { color: "#1f3350", weight: 0.6, fillColor: "#0c1524", fillOpacity: 1 }, interactive: false }).addTo(map);

  const home = [cfg.lat, cfg.lon];
  const target = L.marker(home, { icon: L.divIcon({ className: "", html: '<div class="target"></div>', iconSize: [16, 16] }), interactive: false }).addTo(map);
  L.marker(home, { icon: L.divIcon({ className: "target-label", html: "", iconSize: [0, 0], iconAnchor: [-14, 6] }), interactive: false })
    .addTo(map).getElement().textContent = cfg.label;

  const MAX_ARCS = 45;
  let liveArcs = 0;
  function arcPoints(a, b, n = 48) {
    const [lat1, lon1] = a, [lat2, lon2] = b;
    const cLat = (lat1 + lat2) / 2 + (lon2 - lon1) * 0.25, cLon = (lon1 + lon2) / 2 - (lat2 - lat1) * 0.25;
    const pts = [];
    for (let i = 0; i <= n; i++) {
      const t = i / n, u = 1 - t;
      pts.push([u * u * lat1 + 2 * u * t * cLat + t * t * lat2, u * u * lon1 + 2 * u * t * cLon + t * t * lon2]);
    }
    return pts;
  }
  function fireArc(geo, color) {
    if (!geo || liveArcs >= MAX_ARCS || document.hidden) return;
    liveArcs++;
    const src = [geo.lat, geo.lon];
    const blip = L.marker(src, { icon: L.divIcon({ className: "", html: '<div class="blip"></div>', iconSize: [10, 10] }), interactive: false }).addTo(map);
    blip.getElement().firstChild.style.color = color;
    const line = L.polyline(arcPoints(src, home), { color, weight: 2, opacity: 0.9, className: "arc", interactive: false }).addTo(map);
    const path = line.getElement(), len = path.getTotalLength();
    path.style.color = color;
    path.style.strokeDasharray = `${len} ${len}`;
    path.style.strokeDashoffset = len;
    path.getBoundingClientRect();
    path.style.transition = "stroke-dashoffset 1.1s ease-in, opacity .8s ease 1.4s";
    path.style.strokeDashoffset = "0";
    setTimeout(() => {
      const t = target.getElement().firstChild;
      t.classList.remove("hit"); void t.offsetWidth; t.classList.add("hit");
      path.style.opacity = "0";
    }, 1100);
    setTimeout(() => { map.removeLayer(line); map.removeLayer(blip); liveArcs--; }, 2400);
  }

  // ---- panneaux -----------------------------------------------------------
  function bars(ol, rows, opts = {}) {
    ol.replaceChildren();
    const max = Math.max(1, ...rows.map(r => r[1]));
    for (const [key, n] of rows) {
      const li = el("li");
      if (opts.flag) li.append(el("span", null, flag(key.split("|")[0])));
      const wrap = el("div"); const bar = el("div", "bar");
      bar.style.width = `${(n / max) * 100}%`;
      if (opts.color) bar.style.color = opts.color(key);
      bar.append(el("span", "name", opts.label ? opts.label(key) : key));
      wrap.append(bar); li.append(wrap, el("span", "n", fmt(n)));
      ol.append(li);
    }
  }
  function list(ol, rows, opts = {}) {
    ol.replaceChildren();
    for (const [v, n] of rows) {
      const li = el("li"); const a = el("span", null, opts.text ? opts.text(v) : (v || "(vide)"));
      if (opts.dot) { const d = el("i", "dot"); d.style.background = opts.dot(v); a.prepend(d); }
      li.append(a, el("span", null, fmt(n))); ol.append(li);
    }
  }
  let pathCat = {};   // chemin -> catégorie (pour la pastille de couleur)

  function renderStats(s) {
    $("k-req").textContent = fmt(s.requests);
    $("k-ips").textContent = fmt(s.unique_ips);
    $("k-cc").textContent = fmt(s.n_countries);
    $("k-pw").textContent = fmt(s.logins);
    bars($("cats"), s.cats.filter(c => c[1] > 0).sort((a, b) => b[1] - a[1]),
      { label: k => CATS[k] ? CATS[k].label : k, color: k => CATS[k] ? CATS[k].color : "#888" });
    bars($("top-countries"), s.countries.slice(0, 7), { flag: true, label: k => k.split("|")[1] });
    s.paths.forEach(r => { pathCat[r[0]] = r[2]; });
    list($("top-paths"), s.paths.map(r => [r[0], r[1]]), { dot: p => (CATS[pathCat[p]] || CATS.scan).color });
    list($("top-tools"), s.tools);
    list($("top-creds"), s.creds, { text: v => v.replace(/:$/, ": (vide)") });
    const h = $("hours"), max = Math.max(1, ...s.hours), cur = new Date().getHours();
    if (!h.children.length) for (let i = 0; i < 24; i++) h.append(el("div"));
    s.hours.forEach((n, i) => {
      const d = h.children[i]; d.style.height = `${Math.max(2, (n / max) * 100)}%`;
      d.classList.toggle("cur", i === cur); d.title = `${i}h : ${fmt(n)} requêtes`;
    });
  }

  const times = [];
  setInterval(() => {
    const now = Date.now();
    while (times.length && now - times[0] > 60000) times.shift();
    $("k-rate").textContent = `· ${times.length} / min`;
    $("clock").textContent = new Date().toLocaleTimeString("fr-FR");
  }, 1000);

  function feed(e, animate = true) {
    const li = el("li");
    const t = e.ts ? new Date(e.ts).toLocaleTimeString("fr-FR") : "";
    li.append(el("span", "t", t + " "), el("span", null, flag(e.geo && e.geo.cc) + " "), el("span", "ip", e.ip + " "));
    if (e.type === "login") {
      li.append(el("span", "key", `🔑 ${e.target} `), el("span", "cred", `${e.username}:${e.password || "(vide)"}`));
      li.lastChild.style.color = CATS.login.color;
    } else {
      const c = CATS[e.cat] || CATS.scan;
      const p = el("span", null, e.path); p.style.color = c.color;
      li.append(el("span", "m", (e.method || "") + " "), p, el("span", "tool", "  · " + (e.tool || "")));
    }
    if (!animate) li.style.animation = "none";
    const ul = $("feed"); ul.prepend(li);
    while (ul.children.length > 70) ul.lastChild.remove();
  }

  let lastNow = 0;
  function showNow(e) {
    const t = Date.now();
    if (t - lastNow < 450) return;          // lisible même en rafale
    lastNow = t;
    const box = $("now");
    if (e.type === "login") {
      box.style.borderLeftColor = CATS.login.color;
      $("now-method").textContent = `🔑 ${e.target}`;
      $("now-path").textContent = `${e.username} / ${e.password || "(vide)"}`;
      $("now-path").style.color = CATS.login.color;
    } else {
      const c = CATS[e.cat] || CATS.scan;
      box.style.borderLeftColor = c.color;
      $("now-method").textContent = e.method;
      $("now-path").textContent = e.path;
      $("now-path").style.color = c.color;
    }
    const where = e.geo ? `${flag(e.geo.cc)} ${e.geo.country}${e.geo.city ? " · " + e.geo.city : ""}` : "🏴 pays inconnu";
    $("now-meta").textContent = `${where} · ${e.ip}${e.tool ? " · " + e.tool : ""}${e.cat ? " · " + (CATS[e.cat] || CATS.scan).label : ""}`;
    box.classList.remove("flash"); void box.offsetWidth; box.classList.add("flash");
  }

  function handle(e) {
    times.push(Date.now());
    if (e.type === "http") pathCat[e.path] = e.cat;
    feed(e);
    showNow(e);
    fireArc(e.geo, e.type === "login" ? CATS.login.color : (CATS[e.cat] || CATS.scan).color);
  }

  // ---- WebSocket avec reconnexion ----------------------------------------
  function onData(d) {
    if (d.history) {
      $("feed").replaceChildren();
      d.history.forEach(e => { if (e.type === "http") pathCat[e.path] = e.cat; feed(e, false); });
      if (d.history.length) showNow(d.history[d.history.length - 1]);
    }
    if (d.event) handle(d.event);
    if (d.stats) renderStats(d.stats);
  }
  function connect() {
    if (STATIC_DEMO) {
      $("conn").textContent = "LIVE"; $("conn").className = "badge on";
      STATIC_DEMO.start(onData);
      return;
    }
    const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws`);
    ws.onopen = () => { $("conn").textContent = "LIVE"; $("conn").className = "badge on"; };
    ws.onclose = () => { $("conn").textContent = "hors ligne"; $("conn").className = "badge off"; setTimeout(connect, 2000); };
    ws.onmessage = m => onData(JSON.parse(m.data));
  }
  connect();
})();
