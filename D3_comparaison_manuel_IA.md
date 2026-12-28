# D3 — Analyse comparative IA / approche classique (Juice Shop)

Assistant IA utilise : **Ollama, modele llama3.1:8b, execute localement** (http://localhost:11434). Choix justifie en D6 (minimisation des donnees : aucun prompt ni resultat n'a quitte la machine du labo).

## Tableau comparatif
| Réf | Constat | Trouvé en manuel | Suggéré par l'IA | Catégorie OWASP (2021) correcte | Remarque |
|---|---|---|---|---|---|
| F01 | IDOR sur `/rest/basket/{id}` | Oui (F01) | **Non** — absent de la réponse au Prompt 1, alors que l'endpoint figurait dans le contexte fourni | A01 Broken Access Control | Lacune réelle de l'IA : elle n'a pas relié « identifiant numérique dans l'URL » à un risque IDOR, pourtant un indice classique. |
| F03 | XSS réfléchie dans la recherche (`q=`) | Oui (F03) | Non — l'IA a suggéré une injection SQL sur ce même endpoint (Prompt 1), sans mentionner la XSS | A03 Injection | L'IA a manqué la XSS mais, en creusant sa piste SQLi, **une vraie injection SQL a aussi été trouvée sur ce même endpoint** (F08) : deux failles distinctes coexistent sur `q=`. |
| F08 | Injection SQL booléenne dans la recherche (`q=`) | Non (découverte après coup, suite au test de la piste IA) | **Oui** (Prompt 1) | A03 Injection | **Apport réel de l'IA**, confirmé manuellement (voir F08). À l'inverse de notre première analyse (corrigée ici), ce n'était pas un faux positif. |
| F04 | Bypass auth par injection SQL (login) | Oui (F04) | Oui, indirectement (suggère de tester l'injection sur les formulaires, Prompt 1) ; gabarit Nuclei fourni (Prompt 2) | A03 Injection | Suggestion correcte sur le principe, mais le gabarit Nuclei généré est **techniquement invalide** (voir F-IA-02). |
| F07 | Upload : extension seule vérifiée | Oui (F07) | Oui — « configuration des paramètres de sécurité pour les fichiers uploadés » (Prompt 1) | A04 Insecure Design | Suggestion générique, confirmée pertinente par le test manuel. |
| F-IA-03 | Catégorisation de l'IDOR panier | — | Oui (Prompt 3) | — | **Erreur de classification** : l'IA invente la catégorie « A09 : mauvaise mise en cache » (A09:2021 réel = Security Logging and Monitoring Failures) et cite un CWE imprécis (CWE-306 au lieu de CWE-639). Remédiation technique proposée correcte malgré tout. |

## Faux positifs / erreurs de l'IA documentés

### F-IA-01 — Suggestion incomplète (pas un faux positif : à l'usage, une vraie faille supplémentaire)
- **Suggestion de l'IA (Prompt 1) :** tester une injection SQL sur `/rest/products/search?q=`.
- **Première analyse (erronée, corrigée ensuite) :** nous avions d'abord noté qu'aucune injection SQL n'était confirmée sur ce point (seule la XSS F03 l'était), et classé la suggestion en faux positif.
- **Vérification approfondie :** en testant rigoureusement (`q=' OR '1'='1` → 36/36 résultats ; `q=apple' AND '1'='2` → 0/2 résultats), une **véritable injection SQL booléenne a été confirmée** sur ce même endpoint (voir F08). L'IA avait donc raison sur l'existence d'une injection SQL ici, même si elle n'a pas mentionné la XSS qui coexiste sur le même point d'entrée.
- **Méthode de détection (de notre propre erreur d'analyse) :** re-test systématique avec des charges booléennes contrastées (condition vraie vs condition fausse) et comparaison des comptes de résultats, plutôt qu'un simple essai superficiel.
- **Leçon retenue pour le rapport :** une vérification humaine "rapide" peut elle-même produire un faux négatif sur la suggestion de l'IA ; il faut tester chaque hypothèse avec des cas contrastés avant de la rejeter.

### F-IA-02 — Gabarit Nuclei syntaxiquement invalide
- **Suggestion de l'IA (Prompt 2) :** un gabarit YAML pour Nuclei utilisant des champs `server:`, `templates:`, `vectors:`.
- **Vérification :** ces champs n'existent pas dans le schéma réel de Nuclei (qui utilise `id`, `info`, un bloc `http:` avec `method`, `path`, `matchers`). Voir `evidence/04_ia/nuclei_validation.txt` pour la preuve de l'échec de chargement par le vrai moteur Nuclei.
- **Méthode de détection :** installation de Nuclei v3.11.1 (via `go install`) et tentative de chargement réel du gabarit généré (`nuclei -t nuclei_gabarit_IA.yaml -validate`).
- **Résultat obtenu (preuve formelle) :**
  ```
  [ERR] Error occurred loading template nuclei_gabarit_IA.yaml: cause="Could not load template ...:
  yaml: line 31: mapping values are not allowed in this context"
  [FTL] Could not validate templates: errors occurred during template validation
  ```
  Le moteur Nuclei **refuse même de charger le fichier** : la structure inventée par l'IA (`server:`, `templates:`, `vectors:`) n'existe pas dans son schéma réel.
- **Conclusion :** **faux positif confirmé par un test technique reproductible** (pas seulement une lecture critique) — l'IA a produit un artefact plausible en apparence (indentation YAML propre, vocabulaire crédible) mais totalement inutilisable. C'est exactement le type d'hallucination que le sujet demande de détecter. Preuve : `evidence/04_ia/nuclei_validation.txt` et `nuclei_gabarit_IA.yaml`.

### F-IA-03 — Erreur de classification OWASP (détaillée dans `evidence/04_ia/reponse_prompt3_analyse.md`)

## Synthèse de l'apport de l'IA
- **Ce que l'IA a bien fait :** couvrir rapidement les grandes familles de risques (injection, configuration, sessions, autorisation) à partir d'une simple description textuelle de la cartographie, sans accès direct à l'application ; proposer une remédiation technique globalement correcte pour l'IDOR.
- **Ce que l'IA a manqué ou mal fait :** n'a pas détecté l'IDOR le plus évident du jeu de données fourni (panier) ; a mélangé SQLi et XSS sur un même endpoint ; a utilisé une numérotation OWASP obsolète (2017) et une classification 2021 inventée ; a produit un gabarit Nuclei non fonctionnel.
- **Temps :** la synthèse IA (3 prompts) a pris quelques minutes, contre plusieurs heures pour la cartographie et les tests manuels — mais elle a nécessité une vérification humaine systématique avant d'être utilisable, ce qui réduit le gain net de temps.
