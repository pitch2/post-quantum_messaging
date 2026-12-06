---
Date de création: 2026-09-11 15:39
Dernière modification: vendredi 11 septembre 2026 15:39:08
tags:
  - cryptographie
Liens:
  - https://csrc.nist.gov/projects/post-quantum-cryptography
  - https://csrc.nist.gov/pubs/fips/203/final
  - https://csrc.nist.gov/pubs/fips/204/final
  - https://messervices.cyber.gouv.fr/documents-guides/EN_Position.pdf
  - https://messervices.cyber.gouv.fr/documents-guides/transition_post_quantique_ipsec.pdf
  - https://www.netmeister.org/blog/tls-hybrid-kex.html
  - https://www.cisco.com/c/fr_ca/support/docs/security-vpn/ipsec-negotiation-ike-protocols/115936-understanding-ikev2-packet-exch-debug.pdf
---
```table-of-contents
title: 
style: nestedList # TOC style (nestedList|nestedOrderedList|inlineFirstLevel)
minLevel: 0 # Include headings from the specified level
maxLevel: 0 # Include headings up to the specified level
include: 
exclude: 
includeLinks: true # Make headings clickable
hideWhenEmpty: false # Hide TOC if no headings are found
debugInConsole: false # Print debug info in Obsidian console
```

![[Pasted image 20261011001452.png]]

## Objectifs
- *Authentification* des correspondants
- Garantir la *confidentialité* des messages
- Alerte les utilisateurs si messages *interceptés*

>[!warning] 
>Traduisez chacune de ces exigences en une propriété de sécurité explicite avant de l’implémenter. Pour l’alerte, dites ce que vous détectez exactement et sous quelle hypothèse sur l’attaquant.

## Stack

### Clients p2p 

C'est une relation p2p
```mermaid
graph TD;
Initiateur --> Répondeur
Répondeur --> Initiateur
```

### Chiffrement

Choix sur :
- SEDH - X25519 : algorithme pre-quantique avec une complexité en courbe elliptique
- MEL-KEM-768 : algorithme post-quantique
C'est la combinaison des deux qui permettent une hybridation du chiffrement comme demandé.

>[!warning]
>Comprendre comment l'hybridation est faite entre les deux algos

---

Tous les échanges sont avec les méthodes *send* et *recv* car c'est du binaire (et non send_string, sinon encode et decode tt les échanges en base64.)

- Les nonces Ni et Nr sont généré une fois par conversation
- Les nonces de AES-GCM sont à chaque message regénérer 

----
**Briques protocolaires manquantes pour le projet final** :

- **Gestion de la fragmentation UDP (RFC 7383)** : Nécessaire en conditions réseau réelles pour découper la clé publique ML-KEM-768 (1 184 octets) si le MTU est dépassé (ex. 1 500 octets - en-têtes IP/UDP).
- **Couche Socket Réseau P2P réelle** : Le code tourne pour l'instant de manière séquentielle dans un notebook. Il faut implémenter une couche de transport UDP (`socket.socket(socket.AF_INET, socket.SOCK_DGRAM)`) avec un thread serveur (listening) et client.
- **Authentification hybride des entités (`IKE_AUTH`)** : Le code actuel dérive des clés de session, mais ne réalise pas la signature numérique des paires ($ML\text{-}DSA$ / Dilithium ou certificats) pour se prémunir des attaques _Man-In-The-Middle_ (MitM) sur l'échange initial.
- **Fenêtre anti-rejeu et gestion des numéros de séquence** : Indispensable sur le canal de données ESP/UDP pour détecter la réinjection de paquets chiffrés capturés par un attaquant.