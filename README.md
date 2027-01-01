# THIQA — passerelle de confiance télécom

## 1. THIQA en une phrase

THIQA est une implémentation de référence d'API réseau anti-fraude au standard
CAMARA, adaptée au contexte tunisien, réalisée pour le Critical Infrastructure
Defense Challenge 2027 (SUP'COM).

## 2. Le problème

En Tunisie, le paiement mobile s'authentifie avec un code envoyé par SMS. Ce
canal est attaqué de deux façons :

- **Smishing** : la victime saisit elle-même son code sur un faux site.
- **SIM swap** : le fraudeur obtient une nouvelle SIM au numéro de la victime et
  reçoit ses codes.

## 3. La solution

L'opérateur expose trois signaux à la banque, au format CAMARA :

| Signal | Question posée | Réponse |
|---|---|---|
| SIM Swap | La SIM a-t-elle changé récemment ? | booléen |
| Number Verification | La session en cours correspond-elle à ce numéro ? | booléen |
| Scam Signal | La ligne présente-t-elle un risque en ce moment ? | indicateur |

L'API renvoie un fait, jamais une recommandation : la banque décide.

Number Verification ne détecte pas un SIM swap. Après un swap réussi, elle
répond `true` au fraudeur : c'est le rôle du signal SIM Swap de le signaler.

## 4. Architecture

1. **Simulateur de cœur de réseau** : abonnés, historique des SIM, sessions, SMS
   et transactions, avec des fraudes étiquetées.
2. **API CAMARA** (FastAPI) : SIM Swap et Number Verification, protégées par
   OAuth 2.0.
3. **Moteur de détection** : score des demandes de changement de SIM et
   détecteur de smishing (dialecte tunisien, arabizi, arabe et français).
4. **Corrélateur** : regroupe les événements d'une même ligne en un seul
   incident.
5. **Démonstration** : fausse application bancaire, écran de téléphone, tableau
   de bord analyste.

La spécification complète est dans [CLAUDE.md](CLAUDE.md).

## 5. État d'avancement

Au 1er janvier 2027 :

| Composant | État |
|---|---|
| Détecteur de smishing | Première version : analyse des liens et modèle texte |
| Score des demandes de SIM swap | Règles en dur ; modèle à entraîner |
| Corrélateur | Version simple ; le virement n'est pas encore pris en compte |
| Simulateur réseau | Simulation 5G (Open5GS) avec scénario de SIM swap ; base SQLite minimale (500 abonnés sur les ~10 000 visés ; sessions, SMS et transactions à faire) |
| API SIM Swap | `check` et `retrieve-date` (v1), sans authentification |
| API Number Verification | À faire |
| OAuth 2.0 | À faire |
| Application bancaire | Première version : refuse le virement si la SIM a changé depuis moins de 48 h |
| Écran téléphone, tableau de bord | À faire (démo en console disponible) |

Résultats mesurés du détecteur : voir
[detection/RESULTS.md](detection/RESULTS.md).

## 6. Installation et lancement

### Moteur de détection

Depuis le dossier `detection/` :

```bash
pip install -r requirements.txt
python train_synth.py          # entraîne le modèle sur des données synthétiques
python test_engine.py
python test_sim_risk.py
python demo.py                 # démonstration en console
uvicorn api:app --port 8000    # API interne de détection
```

`train_synth.py` doit être lancé avant la démo et l'API, qui chargent le modèle
qu'il produit.

### API SIM Swap

Depuis la racine du dépôt :

```bash
python -m venv .venv
.venv\Scripts\activate          # Linux : source .venv/bin/activate
pip install -r api/requirements.txt
python simulator/generate.py    # base synthétique
python -m api.test_sim_swap
uvicorn api.main:app --port 8001
```

Les dates de la base sont relatives à sa génération : la régénérer avant une
démonstration.

### Banque de démonstration

Après les étapes précédentes, garder l'API SIM Swap lancée et, dans un second
terminal à la racine (environnement `.venv` activé) :

```bash
python -m bank.test_app
uvicorn bank.app:app --port 8002
```

Ouvrir http://localhost:8002.

### Simulation 5G

Elle demande Linux, Git et Docker. Suivre [readmeSetup.md](readmeSetup.md).

## 7. Répartition de l'équipe

| Membre | Rôle |
|---|---|
| Ghassen Bani | Architecture et API |
| Fedi Jlassi | Détection et corrélation |
| Youssef Feki | Simulateur réseau et données |
| Ahmed Chaabane | Tableau de bord et démonstration |

## 8. Contraintes du challenge

- Aucun test sur un système réel (article 9 du règlement) : le cœur de réseau et
  le SIM swap sont entièrement simulés.
- Données entièrement synthétiques, générées localement.
- Aucun numéro, message ou identifiant réel dans le dépôt.

## 9. Sources

- [CAMARA SimSwap](https://github.com/camaraproject/SimSwap)
- [CAMARA NumberVerification](https://github.com/camaraproject/NumberVerification)
- [Bac à sable Orange SIM Swap](https://docs.developer.orange.com/network-apis/api-catalog/sim-swap/playground/1.0/getting-started)
- [docker_open5gs](https://github.com/herlesupreeth/docker_open5gs), de Supreeth
  Herle (BSD 2-Clause)
- SMS Spam Collection (UCI) et PhishTank, pistes pour compléter les données
- Jeux de données publics cités dans
  [detection/README.md](detection/README.md), réservés à la recherche et exclus
  du modèle soumis
