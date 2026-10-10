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


## Ordre des opérations pour la génération des clés

### Étape 1 : Échange classique (`IKE_SA_INIT`)

#### Initiateur (Alice)

- Génération de sa paire de clés classique $X25519$ (`alice_priv`, `alice_pub_dh`).
    
- Génération de son nonce aléatoire `Ni = secrets.token_bytes(32)`.
    
- **Envoi sur le réseau :** `(alice_pub_dh, Ni)` envoyé au répondeur.
    

#### Répondeur (Bob)

Le répondeur reçoit les informations d'Alice `(alice_pub_dh, Ni)` :

- **Calcul du secret classique partagé :**
    
    $$\text{sk\_classique} = \text{bob\_priv.exchange}(\text{alice\_pub\_dh})$$
    
- **Génération de sa propre paire $X25519$** (`bob_priv`, `bob_pub_dh`).
    
- **Génération de son nonce aléatoire :** `Nr = secrets.token_bytes(32)`.
    
- **Envoi sur le réseau (Réponse) :** `(bob_pub_dh, Nr)` renvoyé à l'initiateur.
    

_(À ce stade, l'initiateur reçoit `bob_pub_dh` et calcule à son tour `sk_classique`. Les deux possèdent le même secret classique)._

### Étape 2 : Échange post-quantique (`IKE_INTERMEDIATE` / RFC 9370)

#### Initiateur (Alice)

- Génération de sa paire de clés post-quantique ML-KEM-768 (`alice_kem_pk`, `alice_kem_sk`).
    
- **Envoi sur le réseau (Chiffré / Fragmenté) :** `alice_kem_pk`.
    

#### Répondeur (Bob)

Le répondeur reçoit `alice_kem_pk` :

- **Encapsulation du secret post-quantique :**
    
    Python
    
    ```
    ciphertext_pq, bob_secret_pq = Kyber768.encaps(alice_kem_pk)
    ```
    
- **Envoi sur le réseau (Réponse) :** `ciphertext_pq`.
    

#### Initiateur (Alice)

L'initiateur reçoit `ciphertext_pq` :

- **Décapsulation du secret post-quantique :**
    
    Python
    
    ```
    alice_secret_pq = Kyber768.decaps(alice_kem_sk, ciphertext_pq)
    ```
    

_(Les deux possèdent maintenant `secret_pq` qui est identique)._

### Étape 3 : Concaténation et Dérivation (HKDF)

Chaque côté exécute localement le même assemblage sans plus rien envoyer sur le réseau :

1. **Concaténation du secret hybride brut :**
    
    Python
    
    ```
    sk_hybride = sk_classique + secret_pq
    ```
    
2. **Dérivation de la clé de session AES-256 via HKDF-SHA384 :**
    
    Python
    
    ```
    session_key = HKDF(
        algorithm=hashes.SHA384(),
        length=32,               # 256 bits pour AES-256
        salt=Ni + Nr,            # Concaténation des deux nonces
        info=b"IKEv2-Hybrid-AES256-Session-Key"
    ).derive(sk_hybride)
    ```
    

### Étape 4 : Canal de données (Données utiles / AES-256-GCM)

Toutes les communications applicatives ultérieures sont chiffrées de façon symétrique avec `session_key` via l'algorithme **AES-256-GCM**.