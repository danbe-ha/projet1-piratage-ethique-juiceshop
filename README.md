# Projet 1 — Piratage Éthique d'une Application Web

**Équipe DANBE** — Ali Benrioui, Rajaa Eddanir, Ziyad Daber
Module *Piratage Éthique* — EMSI Marrakech — Encadrant : M. Yassine Sadqi

## Objet du projet

Évaluation de sécurité complète et autorisée d'**OWASP Juice Shop**, déployée exclusivement
dans un laboratoire local (Docker, 127.0.0.1), jamais exposée à Internet. La démarche
combine une phase d'exploitation **manuelle validée par Burp Suite**, une phase d'**assistance
par intelligence artificielle** (modèle de langage exécuté localement avec Ollama, sans
transmission de données vers un service externe), puis une **analyse comparative critique**
entre les deux approches.

Sept vulnérabilités ont été confirmées et documentées : accès au panier d'un autre
utilisateur (IDOR), publication d'un avis sous une fausse identité, injection de code dans
la recherche (XSS), contournement de l'authentification par injection SQL, accès non
autorisé au panneau d'administration, validation d'upload fondée sur la seule extension du
fichier, et contournement d'une question de sécurité par recherche d'informations publiques
(OSINT).

## Structure du dépôt

| Dossier / fichier | Contenu |
|---|---|
| `lab/` | `docker-compose.yml` du laboratoire (Juice Shop, DVWA, base de données isolée) |
| `mini_agent/` | `mini_agent.py` — agent autonome (« DANBE-Agent ») qui interroge un modèle de langage local (Ollama) et décide lui-même de ses actions contre la cible, avec mémoire de session et auto-détection de preuves |
| `evidence/` | Captures d'écran et journaux de chaque constat, du laboratoire, des échanges avec l'IA et des gabarits Nuclei (le non fonctionnel généré par l'IA, et celui construit par l'équipe) |
| `D1_cartographie_reference.md` | Cartographie initiale de l'application |
| `D2_constats_manuels.md` | Détail des constats confirmés manuellement |
| `D3_comparaison_manuel_IA.md` | Comparaison entre le travail manuel et les réponses de l'IA |
| `D4_remediation.md` | Mesures de remédiation proposées |
| `D6_reflexion_ethique.md` | Réflexion sur l'usage responsable de l'IA (minimisation des données) |

## Cadre et avertissement

Tous les tests ont été réalisés exclusivement sur une installation locale, dans le cadre
d'un projet académique encadré, avec l'autorisation explicite du module. Aucune donnée
personnelle réelle n'a été utilisée. Ce dépôt est fourni à des fins pédagogiques ; il ne
doit pas être utilisé pour tester un système sans autorisation.

## Lancer le laboratoire

```powershell
cd lab
docker compose up -d
```

Juice Shop est alors accessible sur `http://127.0.0.1:3000`.

## Lancer l'agent autonome

```powershell
cd mini_agent
python mini_agent.py
```

Nécessite [Ollama](https://ollama.com) installé localement avec le modèle `llama3.1:8b`
(`ollama pull llama3.1:8b`).
