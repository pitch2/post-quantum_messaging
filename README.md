# Messagerie chiffrée

Messagerie P2P chiffrée avec échange de clés hybride **X25519 + ML-KEM-768** (Kyber768), authentification mutuelle par PSK (PIC), chiffrement des messages en **AES-256-GCM**.

- 3 vidéos de démo sont disponibles (docs > vidéos)
- PICHON_ADRIEN.pdf à la racine est le rendu fait en latex (le code est dans docs > latex)


## Prérequis

- Python 3.12+ et pip
- Docker + docker compose (pour la partie conteneurisée)

> **Pas besoin de liboqs** : ML-KEM-768 vient de `kyber-py`, une implémentation
> pure Python (aucune compilation C). Le dossier `liboqs/` à la racine n'est
> pas utilisé par le code.

Installation des dépendances (venv conseillé) :

```bash
python -m venv env
# Windows :
env\Scripts\activate
# Linux/macOS :
source env/bin/activate

pip install -r requirements.txt
```

## Lancement en local

Depuis la racine du projet :

```bash
python src/client.py
```

Au démarrage, le programme demande si vous êtes l'initiateur :

- **Répondeur** : lancez-le d'abord, il se met en écoute (`bind`) sur le port 5555.
- **Initiateur** : lancez-le ensuite, il se connecte (`connect`) à `127.0.0.1:5555`.

Les deux terminaux échangent ensuite des messages chiffrés (prompt `Vous > `).

## Lancement avec Docker

```bash
docker compose build
docker compose up -d repondeur        # le répondeur écoute sur pqnet:5555
docker compose run --rm initiateur     # l'initiateur s'y connecte et ouvre la conversation
```

Variante test non interactif (handshake + 1 message dans chaque sens, puis exit, affiche `TEST_OK`).
**Les deux commandes doivent tourner en même temps** : le répondeur fait `bind` et attend
l'initiateur — lancé seul, il bloque indéfiniment (c'est le comportement que tu as vu,
le warning « Input is not a terminal » vient du `-T`, il est sans danger) :

```bash
# Terminal 1 : répondeur en arrière-plan (one-off, nom fixe pour le DNS)
docker compose run -d --name mq-test-repondeur repondeur python test_unique.py

# Terminal 2 : initiateur, en pointant PEER_HOST vers le conteneur one-off
# (--no-deps évite de démarrer le service "repondeur" qui tourne client.py)
docker compose run --rm -T --no-deps -e PEER_HOST=mq-test-repondeur initiateur python test_unique.py
```

Nettoyage :
```bash
docker compose down
docker network rm pqnet 2>$null   # (PowerShell) — ou: docker network rm pqnet 2>/dev/null
```

## Tests et benchmark (dossier `dev/`)

Depuis la racine du projet (le venv activé) :

```bash
python dev/_test_handshake_network.py          # handshake complet + anti-rejeu (inproc, sans réseau)
python dev/_bench_report.py [n_sessions] [n_messages]   # défaut: 30 sessions x 30 messages
```
![alt text](./docs/images/image_2.png)

## Variables d'environnement

| Variable | Rôle | Défaut |
|---|---|---|
| `ROLE` | `initiateur` (connecte) ou `repondeur` (écoute) | demandé en interactif si absent |
| `PEER_HOST` | hôte du pair (initiateur seulement) | `127.0.0.1` |
| `PORT` | port TCP du pair | `5555` |

Exemples : `ROLE=repondeur PORT=5555 python src/client.py` ; `ROLE=initiateur PEER_HOST=192.168.1.20 PORT=5555 python src/client.py`

En Docker, ces variables sont posées par `docker-compose.yml` (`PEER_HOST=repondeur` grâce au DNS interne compose).

## Subtilités importantes

- **PSK identique des deux côtés** : la clé pré-partagée est lue dans `src/data/key.json` (`PSK`). Les deux pairs doivent avoir le même fichier, sinon l'authentification (PIC) échoue. Ne commitez pas une vraie PSK.
- **Rôle/ordre de lancement** : toujours lancer le **répondeur avant** l'initiateur (sinon le `connect` échoue). En local sans `ROLE`, répondre « Non » au répondeur, « Oui » à l'initiateur.
- **Logs** : tout est écrit dans `src/logs/client.log` (niveau DEBUG). Attention, `sk_classic` y est loggué en clair en niveau warning — ne pas laisser traîner ce fichier.
- **Environnement de test fermé** : testé sur une même machine / un même réseau Docker ; pas de NAT, pas de découverte de pairs.
- **Windows** : l'activation du venv se fait via `env\Scripts\activate` (PowerShell), et `client.py` force le `SelectorEventLoop` nécessaire à asyncio/ZMQ.


## Organisation :
![alt text](./docs/images/image.png)