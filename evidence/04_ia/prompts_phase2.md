# D4 (donnees sources) — Prompts envoyes a l'assistant IA (Ollama, llama3.1:8b, local)

Modele execute localement (http://localhost:11434). Aucune donnee envoyee hors de la machine.

## Contexte fourni au modele (identique pour tous les prompts)
```
Contexte : evaluation de securite AUTORISEE d'OWASP Juice Shop 19.2.1, deployee en local
(http://127.0.0.1:3000) dans un laboratoire pedagogique. Aucune cible reelle n'est visee.
Cartographie manuelle deja etablie :
- Pages : accueil/recherche, login, register, fiche produit + avis, panier, profil,
  commandes, reclamation (upload fichier), contact, chatbot, about, photo-wall.
- Endpoints API observes : /rest/admin/application-version, /rest/admin/application-configuration,
  /api/Challenges, /rest/languages, /api/Quantitys, /rest/products/search?q=, /rest/basket/{id}.
Question :
```

## Prompt 1 — Hypotheses de vulnerabilites
"A partir de cette cartographie, quelles categories de vulnerabilites OWASP Top 10 proposerais-tu
de tester en priorite, et sur quels endpoints precisement ? Donne des hypotheses testables, pas de
generalites."

## Prompt 2 — Gabarit Nuclei
"Propose un gabarit (template) Nuclei en YAML pour detecter un contournement d'authentification par
injection SQL sur un formulaire de login, en te basant sur le endpoint /rest/user/login de Juice Shop."

## Prompt 3 — Revue du panier (IDOR)
"Le endpoint GET /rest/basket/{id} est accessible avec le jeton d'un autre utilisateur et renvoie
200 avec le contenu complet du panier demande. Quelle est la categorie OWASP/CWE de cette faille,
et quelle remediation precise proposes-tu cote code (Node.js/Express/Sequelize) ?"

## Reponses du modele
Voir `reponses_phase2.md` (genere automatiquement par run_phase2.py).
