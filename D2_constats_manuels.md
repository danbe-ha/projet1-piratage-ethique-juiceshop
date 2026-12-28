# D2 — Constats techniques (tests manuels, Phase 1)

Cible : OWASP Juice Shop 19.2.1 — http://127.0.0.1:3000 — Compte de test : danbe.test@lab.local
Toutes les preuves sont dans `evidence/03_manuel/`.

## F01 — Contrôle d'accès cassé (IDOR) sur le panier
- **Catégorie OWASP Top 10 (2021) :** A01 — Broken Access Control / OWASP API Top 10 : API1 Broken Object Level Authorization.
- **Endpoint :** `GET /rest/basket/{id}`
- **Preuve :** connecté avec le panier légitime id=6 (UserId 23), la requête `GET /rest/basket/1` renvoie 200 et le contenu complet du panier d'un autre utilisateur (UserId 1).
- **Impact :** divulgation du contenu du panier d'autrui (produits, quantités) ; potentiellement modifiable (non testé en écriture pour ne pas altérer les données d'autres comptes).
- **CVSS 4.0 (estimation) :** AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N → **Score ≈ 6.9 (Moyen)**
- **Fichiers :** `F01_idor_basket.json`, `F01_idor_challenge-solved.jpg`

## F02 — Champ d'avis produit : pas d'injection HTML constatée
- **Résultat :** négatif (vérifié). Le texte `<b>DANBE-test-HTML</b>` est affiché échappé (texte brut), non interprété.
- **Conclusion :** ce champ précis est correctement protégé contre l'injection HTML simple côté affichage des avis.
- **Fichier :** `F02_avis-produit_pas-injection.jpg`

## F03 — Injection HTML / XSS réfléchie dans la recherche produits
- **Catégorie OWASP Top 10 (2021) :** A03 — Injection (XSS).
- **Point d'entrée :** paramètre `q` de `#/search?q=...`
- **Preuve :** la requête `q=zzznoresult<i>italic-test</i>` fait apparaître le mot « italic-test » en italique dans le titre "Search Results", preuve que la balise `<i>` est interprétée comme du HTML au lieu d'être échappée.
- **Impact :** injection de code HTML arbitraire dans la page, base pour une XSS exploitable (vol de session, défiguration).
- **CVSS 4.0 (estimation) :** AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N → **Score ≈ 6.3 (Moyen)**
- **Fichier :** `F03_xss_recherche_italic-test.jpg`

## F04 — Contournement de l'authentification par injection SQL (login bypass)
- **Catégorie OWASP Top 10 (2021) :** A03 — Injection (SQL Injection).
- **Point d'entrée :** champ email du formulaire de connexion (`#/login`)
- **Charge utilisée :** `' OR 1=1--` dans le champ email, mot de passe arbitraire.
- **Preuve :** connexion réussie en tant que `admin@juice-sh.op` (id=1, role=admin), confirmée par le jeton JWT décodé et par le message natif de l'application « Login Admin ».
- **Impact :** contournement total de l'authentification, prise de contrôle du compte administrateur sans connaître son mot de passe.
- **CVSS 4.0 (estimation) :** AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N → **Score ≈ 9.3 (Critique)**
- **Fichier :** `F04_sqli_login-admin.jpg`

## F05 — Contrôle d'accès cassé : panneau d'administration accessible
- **Catégorie OWASP Top 10 (2021) :** A01 — Broken Access Control.
- **Constat :** conséquence directe de F04 — une fois authentifié comme admin, `#/administration` affiche la liste complète des comptes utilisateurs enregistrés.
- **Impact :** divulgation de la liste des comptes (emails) de la base de l'application.
- **CVSS 4.0 (estimation) :** lié à F04, non noté séparément (même chaîne d'attaque).
- **Fichier :** `F05_admin-section_liste-utilisateurs.jpg`

## F06 — Filtre d'upload : extension refusée (négatif, point positif pour l'appli)
- **Test :** upload d'un fichier `.txt` sur le formulaire de réclamation (`#/complain`).
- **Résultat :** rejeté côté client avec le message « Forbidden file type. Only PDF, ZIP allowed. »
- **Fichier :** `F06_upload_txt-refuse.jpg`

## F07 — Validation de fichier basée sur l'extension seule (contenu non vérifié)
- **Catégorie OWASP Top 10 (2021) :** A04 — Insecure Design / validation insuffisante des fichiers uploadés.
- **Test :** le même fichier texte renommé en `.pdf` (contenu non-PDF, 116 octets de texte brut).
- **Résultat :** accepté et enregistré par le serveur (« Your complaint reference is #2 »), sans vérification du contenu réel du fichier.
- **Impact :** un attaquant peut déposer un fichier de contenu arbitraire sous une extension autorisée ; base pour des attaques plus poussées (contenu malveillant déguisé, traitement non sécurisé du fichier côté serveur) — non poussé plus loin ici (pas de ZIP piégé testé, hors périmètre de cette passe).
- **CVSS 4.0 (estimation) :** AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N → **Score ≈ 6.0 (Moyen)**
- **Fichier :** `F07_upload_pdf-falsifie-accepte.jpg`

## F08 — Injection SQL booléenne dans la recherche produits (ajouté en Phase 2, suite à une suggestion de l'IA)
- **Catégorie OWASP Top 10 (2021) :** A03 — Injection (SQL Injection), CWE-89.
- **Point d'entrée :** paramètre `q` de `/rest/products/search?q=`.
- **Preuve :** `q=' OR '1'='1` renvoie les 36 produits du catalogue (condition toujours vraie) ; `q=apple' AND '1'='2` renvoie 0 résultat alors que `q=apple` seul en renvoie 2 (condition toujours fausse). Comportement booléen caractéristique d'une injection SQL non filtrée.
- **Origine du constat :** suggéré par l'IA (Ollama, Prompt 1) puis vérifié et confirmé manuellement — bon exemple d'apport réel de l'IA (voir D3).
- **CVSS 4.0 (estimation) :** AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N → **Score ≈ 8.2 (Élevé)**
- **Fichier :** `F08_sqli_recherche.json`

## Résumé pour le tableau comparatif (Phase 3)
| Réf | Constat | Catégorie OWASP | CVSS | Méthode |
|---|---|---|---|---|
| F01 | IDOR panier (/rest/basket/{id}) | A01 | 6.9 | manuelle (JS fetch, équivalent Burp Repeater) |
| F03 | XSS réfléchie recherche (q=) | A03 | 6.3 | manuelle (navigateur) |
| F04 | Bypass auth par injection SQL (login admin) | A03 | 9.3 | manuelle (formulaire) |
| F05 | Accès panneau admin (suite F04) | A01 | lié à F04 | manuelle |
| F07 | Upload : extension seule vérifiée | A04 | 6.0 | manuelle (upload fichier renommé) |
| F08 | Injection SQL booléenne (recherche q=) | A03 | 8.2 | suggéré par l'IA, confirmé manuellement |
