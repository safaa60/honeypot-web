// Moteur de démo 100 % navigateur : simule le trafic du piège (IP de documentation
// RFC 5737, aucune vraie machine) et calcule les mêmes stats que dashboard/app.py.
(function () {
  const D = window.HP_DATA;
  const rnd = (a, b) => a + Math.random() * (b - a);
  const pick = a => a[Math.floor(Math.random() * a.length)];
  const wpick = (arr, wi) => { const tot = arr.reduce((s, x) => s + x[wi], 0); let r = Math.random() * tot;
    for (const x of arr) { r -= x[wi]; if (r <= 0) return x; } return arr[arr.length - 1]; };
  const sample = (a, n) => [...a].sort(() => Math.random() - .5).slice(0, n);
  const ip = () => `${pick(["192.0.2", "198.51.100", "203.0.113"])}.${1 + Math.floor(Math.random() * 254)}`;
  const maskIp = s => s.split(".").slice(0, 3).join(".") + ".x";

  function burst(ts) {
    const o = wpick(D.ORIGINS, 5);
    const g = { country: o[0], cc: o[1], city: o[2], lat: o[3] + rnd(-1.2, 1.2), lon: o[4] + rnd(-1.2, 1.2) };
    const a = ip(); const [tool] = wpick(D.TOOLS, 2);
    const ev = [];
    const n = pick([1, 1, 1, 2, 3, 5]);
    for (let i = 0; i < n; i++) { const p = wpick(D.PATHS, 4);
      ev.push({ ts, type: "http", ip: a, method: p[0], path: p[1], cat: p[2], status: p[3], tool }); }
    const r = Math.random();
    if (r < 0.10) {
      for (let i = 0, k = 1 + Math.floor(Math.random() * 4); i < k; i++) {
        ev.push({ ts, type: "http", ip: a, method: "POST", path: "/wp-login.php", cat: "wordpress", status: 200, tool });
        ev.push({ ts, type: "login", ip: a, target: "wordpress", username: pick(D.USERS), password: pick(D.PASSWORDS), tool });
      }
    } else if (r < 0.15) {
      ev.push({ ts, type: "http", ip: a, method: "POST", path: "/xmlrpc.php", cat: "wordpress", status: 200, tool });
      const u = pick(D.USERS);
      for (const pw of sample(D.PASSWORDS, 3 + Math.floor(Math.random() * 6)))
        ev.push({ ts, type: "login", ip: a, target: "xmlrpc", username: u, password: pw, tool });
    } else if (r < 0.19) {
      ev.push({ ts, type: "http", ip: a, method: "POST", path: "/phpmyadmin/index.php", cat: "phpmyadmin", status: 200, tool });
      ev.push({ ts, type: "login", ip: a, target: "phpmyadmin", username: pick(D.PMA_USERS), password: pick(D.PMA_PASSWORDS), tool });
    }
    return { g, ev };
  }
  function pastTs(hours) {
    let t;
    for (let i = 0; i < 50; i++) { t = new Date(Date.now() - Math.random() * hours * 3600e3);
      if (Math.random() < D.HOUR_WEIGHTS[t.getUTCHours()] / 13) break; }
    return t.toISOString();
  }

  // ---- état / stats (même format que app.py) ----
  const CAT_ORDER = ["secrets", "wordpress", "exploit", "shell", "phpmyadmin", "admin", "scan"];
  const C = () => new Map();
  const inc = (m, k, n = 1) => m.set(k, (m.get(k) || 0) + n);
  const top = (m, n) => [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, n);
  const S = { requests: 0, logins: 0, ips: new Set(), countries: C(), cats: C(), paths: C(), pathCat: {},
              tools: C(), creds: C(), hours: Array(24).fill(0), recent: [] };
  function process(e, g) {
    if (e.type === "http") {
      S.requests++; S.ips.add(e.ip); inc(S.countries, `${g.cc}|${g.country}`); inc(S.cats, e.cat);
      inc(S.paths, e.path); if (!(e.path in S.pathCat)) S.pathCat[e.path] = e.cat; inc(S.tools, e.tool);
      S.hours[new Date(e.ts).getHours()]++;
    } else { S.logins++; inc(S.creds, `${e.username}:${e.password}`); }
    const out = { ts: e.ts, type: e.type, ip: maskIp(e.ip), geo: g };
    if (e.type === "http") Object.assign(out, { method: e.method, path: e.path, cat: e.cat, tool: e.tool, status: e.status });
    else Object.assign(out, { target: e.target, username: e.username, password: e.password });
    S.recent.push(out); if (S.recent.length > 120) S.recent.shift();
    return out;
  }
  const stats = () => ({
    requests: S.requests, logins: S.logins, unique_ips: S.ips.size, n_countries: S.countries.size,
    countries: top(S.countries, 8), cats: CAT_ORDER.map(c => [c, S.cats.get(c) || 0]),
    paths: top(S.paths, 9).map(([p, n]) => [p, n, S.pathCat[p] || "scan"]),
    tools: top(S.tools, 7), creds: top(S.creds, 7), hours: S.hours,
  });

  window.HP_DEMO = {
    config: { demo: true, lat: 48.8566, lon: 2.3522, label: "Honeypot · Paris" },
    start(cb) {
      const hist = [];
      for (let i = 0; i < 260; i++) { const b = burst(pastTs(24)); b.ev.forEach(e => hist.push([e, b.g])); }
      hist.sort((a, b) => a[0].ts < b[0].ts ? -1 : 1).forEach(([e, g]) => process(e, g));
      cb({ history: S.recent.slice(-70), stats: stats() });
      let dirty = false;
      setInterval(() => { if (dirty) { dirty = false; cb({ stats: stats() }); } }, 1000);
      const RATE = 1.5;
      const loop = async () => {
        for (;;) {
          const b = burst(new Date().toISOString());
          for (const e of b.ev) {
            if (!document.hidden) { cb({ event: process(e, b.g) }); dirty = true; }
            await new Promise(r => setTimeout(r, rnd(50, 350)));
          }
          await new Promise(r => setTimeout(r, -Math.log(1 - Math.random()) / RATE * 1000));
        }
      };
      loop();
    },
  };
})();
