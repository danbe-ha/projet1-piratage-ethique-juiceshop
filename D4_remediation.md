# D4 — Remédiation et défense

Pour chaque constat (voir D2), mesure corrective concrète, reliée aux contrôles de durcissement.

## F01 — IDOR panier (/rest/basket/{id})
- **Correction :** vérifier côté serveur que `basket.UserId === req.user.id` avant de renvoyer les données (voir code proposé en D3, F-IA-03 — correct sur le principe malgré la mauvaise classification de l'IA).
- **Durcissement complémentaire :** ne pas exposer d'identifiants numériques séquentiels pour des ressources privées (préférer un identifiant opaque/UUID), journaliser les tentatives d'accès refusées.
- **Référence :** OWASP Cheat Sheet "Authorization".

## F03 — XSS réfléchie (recherche, `q=`)
- **Correction :** échapper systématiquement toute donnée utilisateur avant insertion dans le DOM (côté Angular : éviter `bypassSecurityTrustHtml` sur une entrée utilisateur non filtrée) ; appliquer une Content-Security-Policy stricte.
- **Référence :** OWASP Cheat Sheet "Cross Site Scripting Prevention".

## F04 / F05 — Bypass d'authentification par injection SQL, accès admin
- **Correction :** utiliser des requêtes paramétrées / ORM avec liaison de paramètres (Sequelize `sequelize.query` avec `replacements`, jamais de concaténation de chaînes) pour toute requête impliquant une entrée utilisateur, en particulier le login.
- **Durcissement complémentaire :** verrouillage de compte après N échecs, journalisation des tentatives de connexion, principe du moindre privilège pour le compte admin.
- **Référence :** OWASP Cheat Sheet "SQL Injection Prevention".

## F07 — Upload : extension seule vérifiée
- **Correction :** valider le contenu réel du fichier (signature/magic bytes), pas seulement l'extension ; limiter la taille ; analyser les fichiers uploadés avant stockage (antivirus / sandbox) ; stocker hors du répertoire web exécutable.
- **Référence :** OWASP Cheat Sheet "File Upload".

## F08 — Injection SQL dans la recherche produits
- **Correction :** même principe que F04 — requêtes paramétrées, aucune concaténation de l'entrée `q` dans la clause SQL/LIKE.
- **Référence :** OWASP Cheat Sheet "SQL Injection Prevention".

## Lien avec la séquence 5 (contrôles de durcissement du cours)
L'ensemble des correctifs ci-dessus relève de trois familles vues en cours : validation des entrées (F03, F07, F08, F04), contrôle d'accès/autorisation (F01, F05), et durcissement de la configuration serveur (journalisation, CSP, limitation de débit).
