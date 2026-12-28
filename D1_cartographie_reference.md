# D1 (partie 1) — Référence de cartographie manuelle — Juice Shop

**Cible :** OWASP Juice Shop 19.2.1 — http://127.0.0.1:3000
**Compte de test créé :** danbe.test@lab.local (labo local uniquement)
**Preuves :** voir `evidence/02_cartographie/`

## Pages / écrans recensés
| Écran | Route | Authentification requise |
|---|---|---|
| Accueil / liste produits | `#/` , `#/search` | non |
| Connexion | `#/login` | non |
| Inscription | `#/register` | non |
| Fiche produit + avis | modale depuis la liste | non (avis : oui) |
| Panier | `#/basket` | oui |
| Mot de passe oublié | `#/forgot-password` | non |
| Profil utilisateur | `#/profile` (via "Go to user profile") | oui |
| Commandes & paiement | sous-menu | oui |
| Confidentialité & sécurité | sous-menu | oui |
| Avis client (feedback) | `#/contact` | non |
| Réclamation (upload fichier) | `#/complain` | oui |
| Chat support | `#/chatbot` | oui |
| À propos | `#/about` | non |
| Mur photo | `#/photo-wall` | non |
| Adhésion Deluxe | `#/deluxe-membership` | oui |

## Points de terminaison API observés (via le journal réseau du navigateur)
| Endpoint | Méthode | Rôle |
|---|---|---|
| `/rest/admin/application-version` | GET | version de l'application |
| `/rest/admin/application-configuration` | GET | configuration exposée au client |
| `/api/Challenges/?name=...` | GET | statut des défis (propre à Juice Shop) |
| `/rest/languages` | GET | langues disponibles |
| `/api/Quantitys/` | GET | quantités en stock |
| `/rest/products/search?q=` | GET | recherche produits — **entrée utilisateur, candidate à l'injection** |
| `/rest/basket/{id}` | GET | panier par identifiant numérique — **candidat IDOR (test : changer l'id)** |

## Entrées utilisateur recensées (formulaires)
1. Recherche produits (`q=`) — barre de recherche.
2. Connexion : email + mot de passe.
3. Inscription : email, mot de passe, question de sécurité, réponse.
4. Avis produit (texte libre, max 160 caractères) — **candidat XSS**.
5. Réclamation : texte + upload de fichier — **candidat upload non filtré**.
6. Formulaire de contact (`#/contact`) : avis client, note.

## Référence pour la comparaison Phase 2 (IA)
Ce tableau sert de base « connue manuellement » : toute vulnérabilité confirmée par un outil IA et absente d'ici sera comptée comme un apport réel ; toute suggestion de l'IA sur un endpoint qui n'existe pas ici sera un candidat faux positif à vérifier.
