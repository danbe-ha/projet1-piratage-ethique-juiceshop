# Analyse de la reponse au Prompt 3 (IDOR panier)

**Reponse brute :** voir `reponse_prompt3_raw.txt`

## Ce que l'IA a bien fait
- Identifie correctement le probleme sous-jacent (autorisation manquante sur une ressource identifiee par id).
- Propose un code de remediation globalement correct en Node.js/Express : verifier `basket.userId !== req.user.id` avant de renvoyer les donnees. C'est la bonne approche de principe (verification de propriete de la ressource, pas seulement de l'authentification).

## Erreur factuelle confirmee (a documenter en D3)
- L'IA classe la faille en **« A09 : Utilisation incorrecte de la mise en cache »**. Cette categorie n'existe pas dans l'OWASP Top 10 2021 : A09:2021 designe en realite **"Security Logging and Monitoring Failures"**. L'IA a invente une description de categorie.
- Le CWE propose (**CWE-306 : Missing Authentication for Critical Function**) n'est pas le plus precis pour ce cas : le CWE usuel pour une IDOR est **CWE-639 : Authorization Bypass Through User-Controlled Key**, dans la categorie **A01:2021 - Broken Access Control**.
- **Methode de detection de l'erreur :** comparaison directe avec la liste officielle OWASP Top 10 2021 (https://owasp.org/Top10/) et le catalogue CWE (https://cwe.mitre.org). Aucune verification experimentale necessaire ici, l'erreur est une erreur de connaissance/classification, pas un resultat technique a tester.

## Conclusion pour le rapport (D3)
Ce prompt illustre un cas interessant : l'IA donne une **remediation technique exploitable** mais une **classification normative fausse**. Cela montre la necessite de toujours verifier les references citees par l'IA (ici, la numerotation OWASP) plutot que de les recopier telles quelles dans le rapport.
