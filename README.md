# 🕸️ Honeypot web · ce que les bots cherchent, en direct

Un **faux site WordPress** (avec un faux phpMyAdmin et un faux fichier `.env`) qui attire les robots du monde entier. Chaque URL qu'ils testent (`/wp-login.php`, `/.env`, `/phpmyadmin/`, `/shell.php`…) s'affiche **en temps réel sur une carte du monde**, avec le pays, l'outil utilisé et les mots de passe essayés.

**👉 Démo en ligne (données simulées) : https://safaa60.github.io/honeypot-web/**

![Aperçu du dashboard en mode démo](docs/apercu-dashboard.png)

- **Le piège** (`trap/`) : un petit serveur Python qui imite un vieux WordPress 5.8 sur Apache/PHP. Il enregistre chaque requête et chaque mot de passe envoyé aux faux formulaires (`wp-login.php`, `xmlrpc.php`, phpMyAdmin). **Rien n'est jamais exécuté** : ce sont des pages en dur.
- **Le dashboard** (`dashboard/`) : carte animée, « dernière requête » en gros, ce qu'ils cherchent (secrets, WordPress, failles connues, webshells…), top URL, pays, outils, identifiants, heures.
- **Le rapport « 30 jours »** (`dashboard/rapport.py`) : une page prête à capturer + des fichiers CSV et un `chiffres.json` pour écrire ton post.
- **Mode démo** : trafic simulé pour filmer sans attendre.
- **Coût : 0 €.**

```
 Internet ──► :80 ──► [piège]  ──► events-AAAA-MM-JJ.jsonl ──► [dashboard] ──► ton navigateur
  (bots)           faux WordPress    un fichier par jour          géoloc + stats    127.0.0.1:8080
                   sans Internet                                                    (tunnel SSH)
```

---

## 1. Tester en 1 minute sur ton PC (mode démo)

Il te faut Docker (Docker Desktop sous Windows / macOS). Ouvre un terminal dans le dossier du projet :

```bash
DEMO=1 docker compose up -d --build dashboard
```

> Sous Windows PowerShell : `$env:DEMO=1; docker compose up -d --build dashboard`

Ouvre http://localhost:8080 : la carte s'anime avec des données simulées (badge « MODE DÉMO »). Les IP affichées viennent de plages réservées à la documentation, ce ne sont pas de vraies personnes.

Pour arrêter : `docker compose down`.

**Voir à quoi ressemblera le rapport 30 jours** (données simulées) :

```bash
cd dashboard
python rapport.py --demo --out ../rapport-demo
```

Puis ouvre `rapport-demo/rapport.html` dans ton navigateur. (Python 3.10 ou plus, rien à installer.)

![Aperçu du rapport](docs/apercu-rapport-30-jours.png)

---

## 2. Où l'héberger gratuitement

Pour recevoir de vraies attaques, il faut une machine avec une **IP publique**. Les robots trouvent un nouveau site sur le port 80 en quelques minutes.

| Option | Coût | Remarques |
|---|---|---|
| **Oracle Cloud « Always Free »** (recommandé) | 0 € | VM ARM Ampere A1 ou AMD Micro. Une carte bancaire est demandée pour vérifier ton identité, rien n'est débité tant que tu restes sur les ressources « Always Free ». |
| **GitHub Student Developer Pack** | 0 € (crédits) | Crédits cloud (Azure for Students, DigitalOcean…). Vérifie le montant actuel. Supprime la VM avant la fin des crédits. |
| **Ton PC** | 0 € | Seulement pour le **mode démo**. N'ouvre **pas** le port 80 de ta box : un honeypot ne doit jamais être sur ton réseau perso. |

> Lis les conditions d'utilisation de l'hébergeur. Un honeypot passif (qui ne fait qu'écouter) est en général accepté.

**Bonne nouvelle par rapport au honeypot SSH** : ici, ton vrai SSH reste sur le port 22, tu n'as rien à déplacer.

---

## 3. Déploiement pas à pas sur Oracle Cloud

### Étape 1 · Créer la VM (10 min)

1. Crée un compte sur cloud.oracle.com et connecte-toi.
2. Menu ☰ → **Compute** → **Instances** → **Create instance**.
3. **Image** : clique « Change image » → **Ubuntu** (22.04 ou 24.04).
4. **Shape** : « Change shape » → **Ampere** → `VM.Standard.A1.Flex` avec 1 OCPU et 6 Go (ou `VM.Standard.E2.1.Micro`). Il doit y avoir l'étiquette « Always Free eligible ».
5. **Add SSH keys** : « Generate a key pair for me », puis **télécharge la clé privée** (garde-la précieusement).
6. **Create**. Attends que l'instance soit verte (« Running ») et note son **adresse IP publique**.

### Étape 2 · Ouvrir le port 80 chez Oracle (3 min)

1. Sur la page de l'instance, clique sur le **Virtual cloud network** (sous « Primary VNIC »).
2. Onglet **Security** (ou **Security Lists**) → la « Default Security List » → **Add Ingress Rules**.
3. Remplis : Source CIDR `0.0.0.0/0`, IP Protocol `TCP`, Destination Port Range `80`. Clique **Add Ingress Rules**.

### Étape 3 · Se connecter à la VM

Depuis ton PC (PowerShell ou terminal), dans le dossier où est la clé téléchargée :

```bash
ssh -i ssh-key-XXXX.key ubuntu@IP_PUBLIQUE
```

> Si Windows se plaint des droits de la clé : clic droit sur le fichier → Propriétés → Sécurité → Avancé → désactive l'héritage et ne laisse que ton utilisateur.

### Étape 4 · Ouvrir le port 80 dans le pare-feu de la VM

Les images Ubuntu d'Oracle bloquent tout sauf SSH. Copie-colle :

```bash
sudo iptables -I INPUT 6 -p tcp --dport 80 -m state --state NEW -j ACCEPT
sudo netfilter-persistent save
```

### Étape 5 · Installer Docker

```bash
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker $USER
exit
```

Reconnecte-toi (même commande `ssh` qu'à l'étape 3) pour que ça prenne effet.

### Étape 6 · Envoyer le projet sur la VM

Depuis **ton PC** (pas dans la VM), dans le dossier qui contient le zip :

```bash
scp -i ssh-key-XXXX.key honeypot-web.zip ubuntu@IP_PUBLIQUE:~
```

Puis dans la VM :

```bash
sudo apt-get install -y unzip
unzip honeypot-web.zip && cd honeypot-web
cp .env.example .env
nano .env
```

Dans `nano`, change seulement `HONEYPOT_LAT`, `HONEYPOT_LON` et `HONEYPOT_LABEL` pour la région de ta VM (par exemple Marseille : `43.2965`, `5.3698`, `Honeypot · Marseille`). Enregistre avec **Ctrl+O**, **Entrée**, puis quitte avec **Ctrl+X**.

### Étape 7 · Lancer le honeypot 🚀

```bash
docker compose up -d --build
docker compose logs -f trap
```

Tu verras les premières requêtes arriver (souvent en quelques minutes). **Ctrl+C** pour arrêter de regarder (le honeypot continue de tourner).

### Étape 8 · Couper Internet au piège (recommandé)

Le piège n'a besoin d'aucune connexion sortante. Cette règle l'en empêche, même en cas de bug :

```bash
sudo iptables -I DOCKER-USER -s 172.31.0.0/24 -m conntrack --ctstate NEW -j DROP
sudo netfilter-persistent save
```

Les réponses aux visiteurs passent toujours (elles ne sont pas des « nouvelles » connexions).

### Étape 9 · Ouvrir le dashboard

Le dashboard n'est **pas** visible sur Internet (il écoute seulement sur la VM). Depuis ton PC, ouvre un tunnel SSH :

```bash
ssh -i ssh-key-XXXX.key -L 8080:127.0.0.1:8080 ubuntu@IP_PUBLIQUE
```

Laisse cette fenêtre ouverte et va sur http://localhost:8080 dans ton navigateur. 🎉

Pour vérifier que le faux site marche, ouvre `http://IP_PUBLIQUE/wp-login.php` : tu dois voir une page de connexion WordPress (et ta propre visite dans le dashboard).

---

## 4. Le rapport « J'ai laissé un serveur ouvert 30 jours »

Tout est déjà enregistré pour ça : un fichier par jour avec l'heure, l'IP, l'URL, l'outil (user-agent), la catégorie et les mots de passe testés. Le dashboard garde aussi la géolocalisation de chaque IP.

Après 30 jours (ou quand tu veux), dans la VM :

```bash
cd ~/honeypot-web
mkdir -p rapport-sortie
docker compose run --rm rapport
```

Tu obtiens dans `rapport-sortie/` :

| Fichier | Contenu |
|---|---|
| `rapport.html` | La page complète avec les graphiques, à ouvrir et capturer |
| `chiffres.json` | Les chiffres clés : total, pays, premier bot après X min, IP la plus acharnée, heure de pointe… |
| `pays.csv`, `jours.csv`, `heures.csv`, `jour-x-heure.csv` | Où et quand |
| `urls.csv`, `categories.csv`, `outils.csv`, `user-agents.csv` | Ce qu'ils cherchent et avec quoi |
| `mots-de-passe.csv`, `identifiants.csv`, `couples.csv` | Les mots de passe testés |

Les CSV s'ouvrent directement dans Excel ou LibreOffice (séparateur `;`). Récupère le dossier sur ton PC :

```bash
scp -r -i ssh-key-XXXX.key ubuntu@IP_PUBLIQUE:~/honeypot-web/rapport-sortie .
```

---

## 5. Sécurité : ce qui est fait

| Mesure | Pourquoi |
|---|---|
| Pages 100 % en dur, aucun PHP, aucun fichier envoyé n'est gardé | Rien d'exécutable côté attaquant |
| Faux secrets inventés (`.env`, `.git/config`), domaines `example.invalid` | Aucune vraie donnée exposée |
| Conteneurs en **lecture seule**, utilisateur **non root**, `cap_drop: ALL`, `no-new-privileges` | Même en cas de faille, rien à modifier ni à escalader |
| Limites mémoire / CPU / processus, corps de requête limité à 64 Ko | Résiste aux rafales |
| Garde-fou disque (`MAX_DAY_MB`, 300 Mo par jour) et journaux Docker limités | Le disque ne se remplit pas |
| Piège sans accès Internet (règle `DOCKER-USER`) | Impossible de s'en servir comme rebond |
| Dashboard seulement en local (tunnel SSH) + en-têtes de sécurité + affichage sans `innerHTML` | Les données des attaquants ne peuvent pas injecter de script |
| IP masquées à l'écran et dans le rapport (`203.0.113.x`) | Rien de personnel dans tes captures |

**Ne contre-attaque jamais** : la plupart de ces machines sont elles-mêmes piratées.

**Données personnelles** : les adresses IP en sont, au sens du RGPD. Garde les journaux le temps de ton étude (30 jours), puis supprime-les avec `docker compose down -v`.

---

## 6. Réglages (`.env`)

| Variable | Défaut | Rôle |
|---|---|---|
| `TRAP_PORT` | `80` | Port public du faux site |
| `DASH_PORT` | `8080` | Port local du dashboard |
| `SITE_NAME` | `Atelier Lumen` | Nom du faux blog |
| `DEMO` / `DEMO_RATE` | `0` / `1.5` | Mode démo et nombre de visites simulées par seconde (mets `4` pour une vidéo plus spectaculaire) |
| `MASK_IPS` | `1` | Masque le dernier octet des IP |
| `HONEYPOT_LAT` / `LON` / `LABEL` | Paris | Position de la cible sur la carte |
| `TZ_DISPLAY` | `Europe/Paris` | Fuseau pour « heure des attaques » |
| `MAX_DAY_MB` | `300` | Taille max d'un journal quotidien |
| `DASH_USER` / `DASH_PASS` | vide | Mot de passe du dashboard |

**Géolocalisation** : par défaut l'API gratuite ip-api.com (100 IP par requête, avec cache). Pour une géoloc hors ligne, crée un compte gratuit MaxMind, télécharge `GeoLite2-City.mmdb` et dépose-le dans `geoip/`.

## 7. Format des journaux

Volume Docker `trap-data`, un fichier `events-AAAA-MM-JJ.jsonl` par jour (UTC), une ligne JSON par événement :

```json
{"ts": "2026-12-16T15:37:41+00:00", "type": "http", "ip": "203.0.113.42", "method": "GET", "path": "/.env", "ua": "Go-http-client/1.1", "tool": "Go-http-client", "cat": "secrets", "status": 200}
{"ts": "2026-12-16T15:37:40+00:00", "type": "login", "ip": "203.0.113.42", "target": "wordpress", "username": "admin", "password": "admin123", "tool": "WPScan"}
```

Catégories : `secrets`, `wordpress`, `exploit`, `shell`, `phpmyadmin`, `admin`, `scan`.

Exemple rapide avec `jq` :

```bash
docker compose exec dashboard sh -c "cat /data/events-*.jsonl" | jq -r 'select(.type=="http") | .path' | sort | uniq -c | sort -rn | head -20
```

## 8. Dépannage

- **Le site ne répond pas depuis Internet** : vérifie l'étape 2 (règle Oracle) **et** l'étape 4 (iptables). `sudo iptables -L INPUT -n --line-numbers` doit montrer le port 80 avant la ligne `REJECT`.
- **Toutes les IP sont en 172.x** : tu testes depuis la VM elle-même, c'est normal.
- **Pas de pays** : la géoloc se remplit petit à petit (limite gratuite d'ip-api). Elle rattrape son retard toute seule, ou ajoute la base GeoLite2.
- **Le rapport dit « Permission denied »** : lance `mkdir -p rapport-sortie` avec l'utilisateur `ubuntu` avant `docker compose run --rm rapport`.

## 9. Arborescence

```
trap/        le faux WordPress / phpMyAdmin (trap.py, Dockerfile)
dashboard/   serveur web + WebSocket (app.py), démo (demo.py), rapport (rapport.py), interface (static/)
docs/        aperçus, post LinkedIn
demo-en-ligne/  version 100 % navigateur du dashboard (GitHub Pages, trafic simulé)
geoip/       emplacement de GeoLite2-City.mmdb (facultatif)
```

Licences tierces : Leaflet (BSD-2), world-atlas / Natural Earth (ISC, domaine public), topojson-client (ISC), voir `dashboard/static/vendor/`. Code du projet sous licence MIT.
