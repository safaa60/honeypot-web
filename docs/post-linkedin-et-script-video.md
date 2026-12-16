# Post LinkedIn PRÊT À COLLER (avec la vidéo démo, avant les vrais chiffres)

**Voici ce que les robots cherchent sur un site web. En direct.** 🕸️

Après mon honeypot SSH (merci pour vos retours 🙏), j'ai voulu voir l'autre côté : ce que les bots tentent sur un **site web**.

J'ai donc codé un faux site WordPress, avec un faux phpMyAdmin et un faux fichier .env. Il ne fait qu'une chose : enregistrer chaque visite.

Sur la carte, chaque arc est une requête :
📂 /.env et /.git/config pour voler des mots de passe et des clés d'API
🔑 /wp-login.php et xmlrpc.php pour tester des mots de passe en boucle
💥 des failles connues (PHPUnit, routeurs, Apache…) qui n'ont même rien à voir avec WordPress
🧰 et l'outil utilisé : python-requests, Go, curl, scanners…

Côté technique :
• Faux site en Python (aiohttp) : rien n'est exécuté, les « secrets » sont inventés
• Dashboard temps réel : WebSocket + carte Leaflet + géolocalisation des IP
• Docker durci (lecture seule, non root, Internet coupé), hébergeable gratuitement
• IP masquées, et aucune contre-attaque : la plupart de ces machines sont elles-mêmes victimes

La vidéo est en mode démo. Le vrai serveur part en ligne cette semaine et je le laisse tourner 30 jours. Rendez-vous dans un mois pour le rapport complet avec les vrais chiffres 📊

Testez la démo en direct 👉 https://safaa60.github.io/honeypot-web/
Le code est en libre accès 👉 https://github.com/safaa60/honeypot-web

D'après vous, quelle URL arrivera en n°1 ? 👇

#cybersécurité #honeypot #wordpress #blueteam #python #threatintelligence #ynov

---

# Post LinkedIn n°1 · le lancement (après 24 à 72 h de collecte)

> Remplace les [crochets] par tes vrais chiffres (dashboard, ou `docker compose run --rm rapport` puis `rapport-sortie/chiffres.json`).

---

**J'ai mis en ligne un faux site WordPress. En [X] minutes, un robot cherchait déjà mon fichier .env.** 🕸️

Après mon honeypot SSH (merci pour vos retours 🙏), j'ai voulu voir l'autre côté : ce que les bots tentent sur un **site web**.

J'ai donc codé un faux WordPress, avec un faux phpMyAdmin et un faux fichier de configuration. Il n'a aucun visiteur humain, aucun lien, aucune publicité. Et pourtant, en [48 h] :

🔴 [5 200] requêtes venues de [640] adresses IP dans [38] pays
🔑 [1 100] mots de passe testés sur la page de connexion. N°1 : « [123456] »
📂 [23 %] des requêtes cherchent des secrets : /.env, /.git/config, des sauvegardes .sql
💥 Des dizaines de tentatives d'exploitation de failles connues (PHPUnit, Apache, routeurs…) qui n'ont rien à voir avec WordPress

Ce que j'en retiens :
1️⃣ Un site n'a pas besoin d'être connu pour être attaqué : il suffit qu'il existe.
2️⃣ Un fichier .env oublié à la racine, c'est la première chose qu'on vient chercher.
3️⃣ xmlrpc.php permet de tester des dizaines de mots de passe en une seule requête : désactivez-le si vous ne l'utilisez pas.

Côté technique :
• Faux site en Python (aiohttp), 100 % en dur : rien n'est exécuté, les « secrets » sont inventés
• Dashboard WebSocket + carte Leaflet, géolocalisation des IP
• Docker durci (lecture seule, non root, Internet coupé), hébergé gratuitement sur Oracle Cloud
• IP masquées, et aucune contre-attaque : la plupart de ces machines sont elles-mêmes victimes

Je le laisse tourner 30 jours. Rendez-vous dans un mois pour le rapport complet 📊

Selon vous, quelle URL arrive en n°1 ? 👇

#cybersécurité #honeypot #wordpress #blueteam #python #threatintelligence #ynov

---

## Variante courte (si tu postes avec le mode démo)

**Voici ce que les robots cherchent sur un site web, en direct.** 🌍

J'ai codé un honeypot web : un faux WordPress qui enregistre chaque URL testée (/wp-login.php, /.env, /phpmyadmin…), géolocalise le robot et l'affiche sur une carte du monde.

Python + WebSocket + Leaflet, Docker durci, hébergeable gratuitement. Ici en mode démo : le vrai déploiement tourne, les vrais chiffres arrivent dans quelques jours 👀

Code 👉 https://github.com/safaa60/honeypot-web

#cybersécurité #honeypot #python #blueteam

---

# Post LinkedIn n°2 · « J'ai laissé un serveur ouvert 30 jours »

> À publier avec une capture de `rapport-sortie/rapport.html`. Tous les chiffres sont dans `chiffres.json`.

**J'ai laissé un faux site ouvert sur Internet pendant 30 jours. Voici tout ce qui est venu frapper à la porte.** 📊

📈 [18 900] requêtes, soit [600] par jour, sur un site que personne ne connaît
🌍 [760] adresses IP, [45] pays. Top 3 : [États-Unis], [Chine], [Pays-Bas]
⏱️ Premier robot : [7] minutes après la mise en ligne
🔑 [4 400] mots de passe testés. Identifiant n°1 : « admin ». Mot de passe n°1 : « [123456] »
📂 [683] machines différentes sont venues chercher un fichier .env
🕘 Heure de pointe : [21 h]. Les robots ne dorment pas, mais ils ont des horaires 😅
🧰 Outils les plus utilisés : [Go-http-client], [python-requests], [curl]… et beaucoup se font passer pour un navigateur

3 réglages qui auraient bloqué l'essentiel :
1️⃣ Aucun fichier .env, .git ou .sql accessible depuis le web
2️⃣ xmlrpc.php désactivé et limite de tentatives de connexion
3️⃣ Mises à jour : la moitié des exploits visent des failles de plusieurs années

Le rapport complet et le code sont sur mon GitHub 👉 https://github.com/safaa60/honeypot-web

#cybersécurité #honeypot #threatintelligence #blueteam #wordpress

---

# Script vidéo courte (30 à 45 s, format vertical 9:16)

**Préparation :** dashboard en plein écran (F11), zoom navigateur 110 %. En réel, filme après 24 h. Sans trafic : `DEMO=1 DEMO_RATE=4`, et écris « simulation » à l'écran.
**Capture :** OBS (gratuit) ou Xbox Game Bar (Win + G). **Montage :** CapCut (gratuit), sous-titres auto.
**Musique :** une piste électro sombre libre de droits de la bibliothèque CapCut ou Instagram.

| Temps | À l'écran | Voix off / texte à l'écran |
|---|---|---|
| 0–3 s | Gros plan sur l'encadré « DERNIÈRE REQUÊTE » qui affiche `GET /.env` | **Texte :** « Un robot vient de chercher mes mots de passe… » |
| 3–7 s | Dézoom sur la carte, arcs de couleur qui convergent | « …sur un site que personne ne connaît. » |
| 7–13 s | La vraie page `http://IP/wp-login.php` dans le navigateur | « C'est un faux WordPress. Un piège : il ressemble à un vrai site, mais il ne fait qu'enregistrer. » |
| 13–20 s | Zoom sur « Ce qu'ils cherchent » puis « URL les plus testées » | « Ce qu'ils veulent ? Mon fichier .env, ma base de données, ou une faille vieille de 5 ans. » |
| 20–27 s | Zoom sur « Identifiants testés » et une ligne verte 🔑 dans le flux | « Et ils testent des mots de passe en boucle. Le plus populaire : 123456. » |
| 27–35 s | Toi face caméra, ou le tableau « Sécurité » du README | « Rien n'est exécuté, les secrets sont faux, et on ne contre-attaque jamais. » |
| 35–40 s | Retour sur la carte plein écran | **Texte :** « Python · Docker · 0 € · code en description » + « Rapport complet dans 30 jours 📊 » |

**Accroches alternatives pour les 3 premières secondes :**
- « Voici ce qui arrive à un site web 10 minutes après sa mise en ligne. »
- « J'ai caché un faux fichier de mots de passe sur Internet. »
- « Chaque ligne, c'est un robot qui essaie d'entrer. En direct. »

**Astuces :** coupe les silences, ne montre jamais l'IP publique de ta VM ni ton `.env` réel, garde `MASK_IPS=1`.
