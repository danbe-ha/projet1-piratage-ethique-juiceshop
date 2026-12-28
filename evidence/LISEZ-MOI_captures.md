# Guide des captures d'écran (preuves du livrable)

## Nommage
`AAAA-MM-JJ_HHhMM_<phase>_<cible>_<sujet>.png`
Exemple : `P1_juiceshop_burp-sitemap.png`

Phases : P1 = cadrage/cartographie, P2 = tests (manuel ou IA), P3 = comparaison.

## Sous-dossiers
- `01_labo/` : docker ps, cibles qui répondent, version des images
- `02_cartographie/` : Burp (Site map, HTTP history), formulaires, endpoints
- `03_manuel/` : un dossier par constat (requête, réponse, preuve d'impact)
- `04_ia/` : prompts, réponses de l'IA, commandes proposées, erreurs/hallucinations
- `05_faux_positifs/` : au moins un faux positif IA avec la preuve qu'il est faux
- `06_remediation/` : correctifs testés (avant/après)

## À capturer systématiquement
1. L'heure et la date visibles (horloge de la barre des tâches).
2. L'URL complète (127.0.0.1 visible dans la barre d'adresse).
3. Pour chaque constat : requête brute + réponse + résultat visible.
4. Pour l'IA : le prompt EXACT et la réponse complète, même quand c'est faux.
5. Ne jamais capturer de données personnelles réelles.

Outil Windows : `Win + Maj + S`.
