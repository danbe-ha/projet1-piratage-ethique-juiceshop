# D6 — Réflexion sur l'usage responsable de l'IA (environ une page)

## Minimisation des données
Pour la phase assistée par IA, l'équipe a choisi d'exécuter un modèle **en local via Ollama** (llama3.1:8b) plutôt que d'envoyer les données de cartographie, les résultats de tests ou des extraits de code à un service cloud. Ce choix limite le risque de fuite d'information technique sur l'application testée (même volontairement vulnérable) et répond directement à l'exigence de minimisation des données du module. Les seules données transmises au modèle sont des descriptions génériques d'endpoints et de constats déjà anonymisés (aucune donnée personnelle réelle, le compte de test `danbe.test@lab.local` étant fictif).

## Limites de l'autonomie
L'IA utilisée n'a jamais agi de manière autonome sur la cible : chaque suggestion (hypothèses de test, gabarit Nuclei, remédiation) a été lue, discutée et vérifiée manuellement avant toute action sur Juice Shop. Aucune commande proposée par l'IA n'a été exécutée telle quelle sans compréhension préalable. Ce choix est cohérent avec le principe directeur du module : l'IA assiste l'analyse, elle ne décide pas.

## Responsabilité humaine
Les tests manuels effectués (IDOR, injection SQL, XSS, upload) restent entièrement de la responsabilité de l'équipe : c'est l'équipe qui a choisi les cibles, conçu les charges de test et interprété les résultats. Lorsque l'IA a proposé des éléments faux ou mal classés (confusion de numérotation OWASP, gabarit Nuclei invalide, CWE imprécis), c'est la vérification humaine qui a permis de le détecter — soulignant qu'un résultat généré par un outil n'est une preuve qu'une fois vérifié, comme le rappelle le sujet du projet.

## Enjeux éthiques
Travailler sur une cible volontairement vulnérable et déployée localement élimine le risque principal (atteinte à un tiers), mais pose un enjeu pédagogique : apprendre à ne jamais transposer ces techniques (injection SQL, bypass d'authentification) sur un système réel sans autorisation écrite explicite, quel que soit l'outil (classique ou IA) utilisé. Le travail avec l'IA ajoute un enjeu spécifique : la tentation de faire confiance à une réponse bien formulée et détaillée (le gabarit Nuclei invalide, par exemple, est syntaxiquement convaincant) sans la vérifier techniquement. L'équipe retient de cet exercice qu'une automatisation plus poussée (comme un agent autonome) nécessiterait des garde-fous supplémentaires, absents de cette configuration volontairement supervisée pas-à-pas.
