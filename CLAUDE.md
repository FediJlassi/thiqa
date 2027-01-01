# THIQA — passerelle de confiance télécom

Implémentation de référence d'API réseau anti-fraude conformes au standard
CAMARA, adaptée au contexte tunisien.

Contexte : Critical Infrastructure Defense Challenge 2027 (SUP'COM).
Équipe : Ghassen Bani, Fedi Jlassi, Youssef Feki, Ahmed Chaabane.

---

## Le problème

En Tunisie, l'authentification des paiements repose sur un code envoyé par SMS.
Ce canal est attaqué des deux côtés :

- **Smishing** — l'utilisateur donne lui-même son code sur un faux site.
- **SIM swap** — le fraudeur obtient une nouvelle SIM au numéro de la victime
  et reçoit ses codes.

Aucun opérateur tunisien n'expose les API anti-fraude du standard CAMARA,
contrairement au Qatar, à la Colombie, à l'Italie et au Brésil.

## La solution

Trois signaux exposés par l'opérateur derrière une interface conforme CAMARA,
alimentés par un moteur de détection adapté au contexte local.

| Signal | Question posée | Réponse |
|---|---|---|
| SIM Swap | la SIM a-t-elle changé dans les N dernières heures ? | booléen |
| Number Verification | la session connectée correspond-elle à ce numéro ? | booléen |
| Scam Signal | la ligne présente-t-elle un risque en ce moment ? | indicateur |

**Distinction à ne jamais perdre de vue dans le code :**
SIM Swap interroge un *enregistrement passé*. Number Verification interroge une
*session en cours*. Après un SIM swap réussi, Number Verification répond `true`
pour le fraudeur — c'est normal, ce n'est pas son rôle de le détecter.

---

## Contraintes impératives

- **Aucun test sur un système réel.** Règlement du challenge, article 9.
- **Données entièrement synthétiques**, générées localement.
- Aucun accès à un vrai cœur de réseau : tout est simulé.
- Les spécifications CAMARA sont publiques (Apache 2.0) — les suivre à la
  lettre, ne pas inventer de format maison.

---

## Composants à construire

### 1. Simulateur de cœur de réseau

Base de données locale (SQLite suffit).

```
subscribers    msisdn, created_at, region_habituelle
sim_history    msisdn, iccid, activated_at, channel, region_demande
sessions       msisdn, ip_address, started_at, ended_at
sms_log        msisdn, sender, body, received_at, is_auth_code
transactions   msisdn, amount, merchant, requested_at, status
```

Générer ~10 000 abonnés, avec une minorité de scénarios frauduleux étiquetés
pour pouvoir mesurer le taux de détection et de faux positifs.

### 2. Les API CAMARA (FastAPI)

**SIM Swap** — deux points d'entrée, conformes à la spécification :

```
POST /sim-swap/v1/check
  body    { "phoneNumber": "+216...", "maxAge": 48 }
  réponse { "swapped": true }
  maxAge en heures : min 1, max 2400, défaut 240

POST /sim-swap/v1/retrieve-date
  body    { "phoneNumber": "+216..." }
  réponse { "latestSimChange": "2027-01-01T12:00:00Z" }   ou null
```

**Number Verification** :

```
POST /number-verification/v2/verify
  body    { "phoneNumber": "+216..." }
  réponse { "devicePhoneNumberVerified": true }

GET  /number-verification/v2/device-phone-number
```

Authentification : OAuth 2.0, portée déclarant la finalité
(`openid dpv:FraudPreventionAndDetection sim-swap:check`).
Un serveur d'autorisation minimal suffit pour la démonstration.

**Principe de conception à respecter partout : l'API renvoie un fait, jamais une
recommandation.** C'est le consommateur (la banque) qui décide de l'action.

### 3. Moteur de détection

**Score de risque sur les demandes de changement de SIM.**
Variables : délai depuis la dernière modification des coordonnées du compte,
écart entre la région de la demande et la zone d'usage habituelle, durée
d'inactivité préalable, volume de SMS d'authentification dans l'heure suivant
l'activation, rapidité de la procédure.
Modèle : forêt aléatoire. **L'explicabilité prime sur la précision** — le système
doit pouvoir justifier chaque score à un conseiller.

**Détecteur de smishing.**
Trois familles de caractéristiques :
- texte — marqueurs d'urgence, amende, colis, faux numéro de dossier ;
  entraîné sur le **dialecte tunisien, l'arabizi et l'alternance arabe/français**
  (c'est le différenciateur du projet) ;
- lien — âge du domaine, typosquatting sur les marques tunisiennes, et contrôle
  de l'extension `.tn` pour tout message se présentant comme administratif ;
- flux — détection de campagne par volume et similarité.

### 4. Corrélateur

Fenêtre temporelle glissante, indexée par numéro de ligne.

```python
fenetre = defaultdict(list)

def nouvel_evenement(ligne, type_evt, instant):
    fenetre[ligne] = [e for e in fenetre[ligne]
                      if instant - e.instant < timedelta(hours=2)]
    fenetre[ligne].append(Evenement(type_evt, instant))

    types = [e.type for e in fenetre[ligne]]
    if ("sim_changee" in types and "rafale_codes" in types
            and type_evt == "virement"):
        lever_incident(ligne, fenetre[ligne])
```

Produit **un incident unique et consolidé**, pas trois alertes séparées.
C'est l'apport technique central du projet.

### 5. Décors de démonstration

Volontairement minimalistes — ce ne sont pas le produit :
- fausse application bancaire : champ montant, bouton valider, message de refus ;
- écran de téléphone affichant une demande d'approbation ;
- tableau de bord analyste affichant les incidents corrélés.

---

## Ordre de construction

Construire d'abord la chaîne complète avec des **règles écrites en dur**, puis
remplacer les règles par les modèles entraînés. Ainsi il existe toujours quelque
chose de démontrable.

1. Simulateur de réseau + jeu de données synthétiques
2. API SIM Swap et Number Verification, règles simples
3. Simulateur bancaire consommant les API, de bout en bout
4. Moteur de score et classifieur smishing
5. Corrélateur et tableau de bord
6. Mesure du taux de détection et du taux de faux positifs

---

## Ressources

- Spécifications CAMARA : https://github.com/camaraproject/SimSwap
  et https://github.com/camaraproject/NumberVerification
- Bac à sable Orange SIM Swap, pour vérifier le format réel des réponses :
  https://docs.developer.orange.com/network-apis/api-catalog/sim-swap/playground/1.0/getting-started
- Corpus de messages indésirables, à compléter par des messages tunisiens :
  SMS Spam Collection (UCI)
- Liens d'hameçonnage : PhishTank

---

## Conventions

- Code et commentaires en français, noms de variables en anglais.
- Toute donnée de test est synthétique et générée par le dépôt lui-même ;
  ne jamais committer de numéro, de message ou d'identifiant réel.
- Les réponses d'API suivent strictement les schémas CAMARA : ne pas ajouter de
  champ propriétaire dans les réponses normalisées.
