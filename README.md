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
| Simulateur réseau | Base SQLite de 10 000 abonnés synthétiques ; simulation 5G (Open5GS) séparée, non reliée à la base |
| API SIM Swap v1 et Number Verification v2 | Faites, réponses testées contre les définitions CAMARA |
| OAuth 2.0 | Serveur minimal pour la démonstration (jetons en mémoire) |
| Score des demandes de SIM swap | Règles en service ; forêt aléatoire écrite mais jamais exécutée (bibliothèque bloquée par Windows sur le poste de développement) |
| Détecteur de smishing | Analyse des liens et modèle texte ; détection de campagne ; âge du domaine non traité ; API séparée, non reliée à la banque |
| Corrélateur | Changement de SIM, rafale de codes et virement en 2 h |
| Banque, écran téléphone, tableau de bord | Première version |
| Scam Signal | Pas d'API : les incidents ne sont visibles que sur le tableau de bord |

Mesures : [MEASURES.md](MEASURES.md) et
[detection/RESULTS.md](detection/RESULTS.md).

## 6. Installation et lancement

Depuis la racine du dépôt (Python 3.12) :

```bash
python -m venv .venv
.venv\Scripts\activate          # Linux : source .venv/bin/activate
pip install -r api/requirements.txt
python run_demo.py
```

`run_demo.py` régénère la base, puis lance :

| Page | Adresse |
|---|---|
| API CAMARA | http://localhost:8001/docs |
| Banque | http://localhost:8002 |
| Téléphone | http://localhost:8002/phone |
| Tableau de bord | http://localhost:8003 |

Scénario : un virement du client `001` demande une approbation sur le téléphone ;
un virement du client `002` (SIM changée) est refusé et ouvre un incident.

### Tests et mesures

```bash
python -m api.test_sim_swap
python -m api.test_number_verification
python -m api.test_conformance
python -m bank.test_app
python -m detection.test_correlator
python measure.py
```

### Moteur de smishing

Depuis le dossier `detection/` :

```bash
python train_synth.py          # à lancer avant la démo et l'API
python test_engine.py
python test_sim_risk.py
python demo.py
uvicorn api:app --port 8000
```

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
