# Mesures

Générées le 01/01/2027 par `python measure.py`.

**Limite à dire clairement :** toutes les données sont synthétiques, produites par
`simulator/generate.py`. Ces chiffres montrent que la chaîne fonctionne ; ils ne prédisent
pas les performances sur un réseau réel.

| Détecteur | Fraudes détectées | Fausses alertes |
|---|---|---|
| Règles (changements de SIM) | 188/207 (91%) | 188/1030 (18.3%) |
| Forêt aléatoire (mêmes cas que les règles) | non mesurée (bibliothèque bloquée) | non mesurées |
| Corrélateur (toutes les lignes) | 154/207 (74%) | 42/9793 (0.4%) |

Le corrélateur ne peut signaler qu'une fraude qui va jusqu'au virement après une rafale de
codes : il complète le score, il ne le remplace pas.
