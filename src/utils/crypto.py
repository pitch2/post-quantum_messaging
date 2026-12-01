# Internal libs
import os
import hmac
import hashlib
import json
import secrets

# Cryptography libs
from cryptography.hazmat.primitives.asymmetric import x25519

from kyber_py.kyber import Kyber768
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM



from utils.colors import *
import utils.logger as lgr
from utils.metrics import metrics

# Constantes du proof d'identité (IKE_AUTH)
SHA384_LEN = 48          # taille du tag HMAC-SHA384 en octets
AUTH_AAD = b"IKE_AUTH"   # AAD utilisé pour chiffrer les paquets d'authentification


def load_psk_bytes() -> bytes:
    """PSK en bytes (hmac.new exige des bytes) ; même fichier chargé des deux côtés."""
    key_path = os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "data", "key.json")
    )
    with open(key_path) as f:
        return json.load(f)["PSK"].encode("utf-8")

class Crypto_layer_initiator():
    def __init__(self, debug):
        self.debug = debug
        self.logger = lgr.setup_logger("client")
        
        self.sk_classic = None
        self.ID = b"initiateur@client"
        self.PSK = self.get_PSK()


        # Initiator var
        self.initiator_public_key_X255 = None
        self.initiator_private_key_X255 = None

        self.initiator_public_key_X255_network = None
        self.initiator_nonce = secrets.token_bytes(32)

        self.initiator_pk = None
        self.initiator_sk = None
        self.nonce_aes = os.urandom(12)
        
        self.encrypted_key_ike = None

        # Receiver data 
        self.receiver_nonce = None
        self.receiver_public_key = None

        # Algo
        self.aesgcm_algo = None

        self.sk_hybrid = None

        self.aesgcm_prepare_function = None
        self.aesgcm_decode_function = None

        self.seq_msg = 0          # compteur d'envoi (miens)
        self.last_seq_recv = -1   # dernier seq reçu de l'interlocuteur (anti-rejeu)


    # HandCheck part #

    def INIT_gen_initiator_create(self) -> bytes:
        try:
            with metrics.measure_cpu("x25519_keygen"):
                self.initiator_private_key_X255 = x25519.X25519PrivateKey.generate()
                self.initiator_public_key_X255 = self.initiator_private_key_X255.public_key()

            self.initiator_public_key_X255_network = self.initiator_public_key_X255.public_bytes_raw().hex()


            first_packet_from_initiator = {
                "type" : "IKE_SA_INIT", # C'est le type qui permet d'identifié à quoi correspond le paquet
                "Initiator_public_key" : self.initiator_public_key_X255_network,
                "Nonce_Initiator" : self.initiator_nonce.hex()
            }

            first_packet_network = json.dumps(first_packet_from_initiator).encode('utf-8')
            self.logger.info(f"First packet of handcheck : {first_packet_network}")

            if self.debug:
                print(gris(f"\n \
                    Première étape du Handcheck post-quantique: \n \
                    Votre clé public sous x25519: {self.initiator_public_key_X255_network} \n \
                    Et votre nonce (unique pour cette conversation): {self.initiator_nonce}"
                ))

            return first_packet_network
        
        except Exception as e:
            self.logger.error(e)
            raise e

    def INIT_get_receiver(self, packet:json) -> bytes:
        try:
            self.logger.debug("Start read data and define sk_classic of INITIATOR")
            self.receiver_public_key = bytes.fromhex(packet["Receiver_public_key"])
            self.receiver_nonce= bytes.fromhex(packet["Nonce_receiver"])

            self.receiver_public_key = x25519.X25519PublicKey.from_public_bytes(self.receiver_public_key)

            with metrics.measure_cpu("x25519_exchange"):
                self.sk_classic = self.initiator_private_key_X255.exchange(self.receiver_public_key)

            if self.debug:
                print(gris(f"Votre sk_classic est : {self.sk_classic}"))

            self.logger.warning(f"sk_classic de l'initiateur : {self.sk_classic}")

        except Exception as e: 
            self.logger.error(e)
            raise e 

    def create_IKE_INTERN_init(self) -> bytes:
        try:
            with metrics.measure_cpu("mlkem768_keygen"):
                self.initiator_pk, self.initiator_sk = Kyber768.keygen()
            self.create_AESGCM_function()

            with metrics.measure_cpu("aesgcm_encrypt_kem_pk"):
                self.encrypted_key_ike = self.aesgcm_algo.encrypt(
                    self.nonce_aes, self.initiator_pk, associated_data=b"IKE_INTERMEDIATE"
                )

            packet = {
                "type" : "IKE_INTERMEDIATE",
                "nonce" : self.nonce_aes.hex(),
                "ciphertext" : self.encrypted_key_ike.hex()
            }
            packet_bytes = json.dumps(packet).encode("utf-8")

            if self.debug:
                print(gris(f"\n \
                - IKE_INTERMEDIATE - \n \
                Le nonce AES : {self.nonce_aes} \
                "
            ))

            self.logger.debug(f"La clé public ML-KEM (initiateur): {self.encrypted_key_ike.hex()}")
            
            return packet_bytes
        
        except Exception as e:
            self.logger.error(e)
            raise e

    def process_IKE_INTERN_rcv(self, packet: dict) -> None:
        try:
            nonce_rcv = bytes.fromhex(packet["nonce"])
            ct_rcv = bytes.fromhex(packet["ciphertext"])

            self.kem_ct = ct_rcv
            with metrics.measure_cpu("mlkem768_decaps"):
                self.kem_secret = Kyber768.decaps(self.initiator_sk, ct_rcv)
            self.logger.info("kem_secret dérivé (décapsulation OK)")

        except Exception as e:
            self.logger.error(e)
            raise e

    def create_AESGCM_function(self):
        try:
            with metrics.measure_cpu("hkdf_ike_key"):
                ike_key_sender = HKDF(
                    algorithm=hashes.SHA384(),
                    length=32,
                    salt = self.initiator_nonce + self.receiver_nonce,
                    info=b"IKEv2-SK-Protection-Quantique"
                ).derive(self.sk_classic)

            self.aesgcm_algo = AESGCM(ike_key_sender)

        except Exception as e:
            self.logger.error(e)
            raise e

    def get_PSK(self) -> str:
        key_path = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "..", "src" ,"data", "key.json")
        )
        with open(key_path) as f:
            return json.load(f)["PSK"]

    def _build_transcript(self) -> bytes:
        """Octets bruts de tout ce qui a été échangé pendant le handshake.
        Doit être identique byte-à-byte chez le récepteur (même ordre)."""
        return (
            self.initiator_nonce + self.receiver_nonce
            + self.initiator_public_key_X255.public_bytes_raw()
            + self.receiver_public_key.public_bytes_raw()
            + self.initiator_pk + self.kem_ct
        )

    def identity_proof_check_send(self) -> bytes:
        try:
            if self.PSK is None:
                raise ValueError("No PSK loaded from data/key.json")

            transcript = self._build_transcript()

            with metrics.measure_cpu("hmac_sha384_proof"):
                proof = hmac.new(self.PSK.encode("utf-8"), self.ID + transcript, hashlib.sha384).digest()

            nonce_auth = os.urandom(12)
            with metrics.measure_cpu("aesgcm_encrypt_auth"):
                ciphertext_auth = self.aesgcm_algo.encrypt(nonce_auth, self.ID + proof, AUTH_AAD)

            self.logger.info("Proof d'identité de l'initiateur généré")

            packet = {
                "type" : "IKE_AUTH",
                "nonce" : nonce_auth.hex(),
                "ciphertext" : ciphertext_auth.hex()
            }
            return json.dumps(packet).encode("utf-8")

        except Exception as e:
            self.logger.error(e)
            raise e

    def identity_proof_check_rcv(self, packet: dict) -> None:
        try:
            nonce_auth = bytes.fromhex(packet["nonce"])
            ciphertext_auth = bytes.fromhex(packet["ciphertext"])

            with metrics.measure_cpu("aesgcm_decrypt_auth"):
                payload_auth = self.aesgcm_algo.decrypt(nonce_auth, ciphertext_auth, AUTH_AAD)

            recu_id = payload_auth[:-SHA384_LEN]
            recu_proof = payload_auth[-SHA384_LEN:]

            with metrics.measure_cpu("hmac_sha384_verify"):
                expected_proof = hmac.new(self.PSK.encode("utf-8"), recu_id + self._build_transcript(), hashlib.sha384).digest()

            if not hmac.compare_digest(recu_proof, expected_proof):
                raise ValueError("Échec d'authentification du répondeur")

            self.peer_id = recu_id
            self.logger.info(f"Répondeur authentifié : {recu_id.decode('utf-8')}")

        except Exception as e:
            self.logger.error(e)
            raise e

    def hybride_msg_create(self):
        self.sk_hybrid = self.sk_classic + self.kem_secret

        session_key_a2b = HKDF(
            algorithm=hashes.SHA384(),
            length=32,
            salt = self.initiator_nonce + self.receiver_nonce,
            info=b"IKEv2-Hybrid-AES256-PQ-A2B"
        ).derive(self.sk_hybrid)

        session_key_b2a = HKDF(
            algorithm=hashes.SHA384(),
            length=32,
            salt = self.initiator_nonce + self.receiver_nonce,
            info=b"IKEv2-Hybrid-AES256-PQ-B2A"
        ).derive(self.sk_hybrid)

        self.aesgcm_prepare_function = AESGCM(session_key_a2b)
        self.aesgcm_decode_function = AESGCM(session_key_b2a)

    def prepare_encode_packet(self, message: str) -> str:
        try:
            seq = self.seq_msg
            AAD_MSG = f"app_msg:{seq}".encode()

            uniq_nonce = os.urandom(12)

            with metrics.measure_cpu("aesgcm_encrypt_msg"):
                ciphertext_msg = self.aesgcm_prepare_function.encrypt(
                    nonce=uniq_nonce,
                    data=message.encode("utf-8"),
                    associated_data=AAD_MSG
                )

            self.seq_msg += 1  # incrémenté APRÈS l'envoi effectif

            packet = {
                "type" : "app_msg",
                "seq" : seq,
                "nonce" : uniq_nonce.hex(),
                "ciphertext" : ciphertext_msg.hex()
            }
            return json.dumps(packet)

        except Exception as e:
            self.logger.error(e)
            raise e

    def decode_packet(self, packet: dict):
        try:
            seq = packet["seq"]
            AAD_MSG = f"app_msg:{seq}".encode()

            nonce_recu = bytes.fromhex(packet["nonce"])
            ciphertext_recu = bytes.fromhex(packet["ciphertext"])

            if seq <= self.last_seq_recv:
                self.logger.critical(
                    f"Paquet rejoué détecté (seq={seq} <= {self.last_seq_recv})"
                )
                return None

            with metrics.measure_cpu("aesgcm_decrypt_msg"):
                message_dechiffre = self.aesgcm_decode_function.decrypt(
                    nonce=nonce_recu,
                    data=ciphertext_recu,
                    associated_data=AAD_MSG
                )

            self.last_seq_recv = seq
            self.logger.info(f"Dechiffrement successfull {packet} -> {message_dechiffre}")
            return message_dechiffre.decode("utf-8")

        except Exception as e:
            self.logger.error(f"❌ Échec du déchiffrement : {e}")
            return None


class Crypto_layer_receiver():
    def __init__(self, debug):
        self.debug = debug
        self.logger = lgr.setup_logger("client")

        self.sk_classic = None
        self.ID = b"repondeur@client"
        self.PSK = load_psk_bytes()

        # Initiator var
        self.initiator_nonce = None
        self.received_pub_bytes_from_initiator = None

        self.nonce_aes_initiator = None
        self.encrypted_key_ike_initiator = None
        self.decrypted_initiator_kem_pk = None

        # MY / Receivers var
        self.receiver_public_key_X255 = None
        self.receiver_private_key_X255 = None
        self.receiver_nonce = secrets.token_bytes(32)

        self.kem_secret = None     # résultat de l'encapsulation
        self.kem_ct = None         # ciphertext KEM que ce récepteur produit et renvoie

        self.sk_hybrid = None

        #Algo
        self.aesgcm_algo = None
        self.seq_msg = 0          # compteur d'envoi (miens)
        self.last_seq_recv = -1   # dernier seq reçu de l'interlocuteur (anti-rejeu)

        self.aesgcm_prepare_function = None
        self.aesgcm_decode_function = None



    def process_IKE_SA_INIT_rcv(self, packet:json) -> bytes:
        try:
            self.logger.debug("Start stock packet and generate my keys")
            # Read the data of initiator
            self.received_pub_bytes_from_initiator = x25519.X25519PublicKey.from_public_bytes(
                bytes.fromhex(packet["Initiator_public_key"])
            )
            self.initiator_nonce = bytes.fromhex(packet["Nonce_Initiator"])

            # Generate my keys
            self.receiver_private_key_X255 = x25519.X25519PrivateKey.generate()
            self.receiver_public_key_X255 = self.receiver_private_key_X255.public_key()

            with metrics.measure_cpu("x25519_exchange"):
                self.sk_classic = self.receiver_private_key_X255.exchange(self.received_pub_bytes_from_initiator)

            # Dérivation de la clé de protection IKE : nécessaire AVANT de déchiffrer IKE_INTERMEDIATE
            self.create_AESGCM_function()

            response_packet = {
                "type" : "IKE_SA_INIT",
                "Receiver_public_key" : self.receiver_public_key_X255.public_bytes_raw().hex(), #construction direct mtn que c'est compris
                "Nonce_receiver" : self.receiver_nonce.hex()
            }

            response_packet_bytes = json.dumps(response_packet).encode('utf-8')

            if self.debug:
                print(gris(f"\n \
                - IKE_SA_INIT - \n \
                --> Les informations de l'initiateur ont été bien reçu\n \
                Le nonce de l'initiateur est : {self.initiator_nonce} \
                \n \n \n \
                Votre sk_classic est : {self.sk_classic}, (elle est identique à votre interllocuteur)"
                ))

            self.logger.warning(f"sk_classic du receveur : {self.sk_classic}")

            return response_packet_bytes
        
        except Exception as e:
            self.logger.error(e)
            raise e


    def process_IKE_INTERN_rcv(self, packet:json) -> bytes:
        try:
            self.nonce_aes_initiator = bytes.fromhex(packet["nonce"])
            self.encrypted_key_ike_initiator = bytes.fromhex(packet["ciphertext"])

            with metrics.measure_cpu("aesgcm_decrypt_kem_pk"):
                self.decrypted_initiator_kem_pk = self.aesgcm_algo.decrypt(self.nonce_aes_initiator, self.encrypted_key_ike_initiator, associated_data=b"IKE_INTERMEDIATE")

            # Encapsulation avec la pk KEM de l'initiateur -> secret + ct à renvoyer
            with metrics.measure_cpu("mlkem768_encaps"):
                self.kem_secret, self.kem_ct = Kyber768.encaps(self.decrypted_initiator_kem_pk)

            if self.debug:
                print(gris(f"\n \
                - IKE_INTERMEDIATE - \n \
                Le nonce AES : {self.nonce_aes_initiator} \
                "
                ))

            self.logger.debug(f"La clé public ML-KEM (initiateur): {self.encrypted_key_ike_initiator.hex()}")
            self.logger.info("kem_secret du récepteur dérivé (encapsulation OK)")

            # Réponse au initiateur : le ct du KEM (déjà un chiffré KEM, envoyé en clair)
            response_packet = {
                "type" : "IKE_INTERMEDIATE",
                "nonce" : "",
                "ciphertext" : self.kem_ct.hex()
            }
            return json.dumps(response_packet).encode("utf-8")
        
        except Exception as e:
            self.logger.error(e)
            raise e

    def _build_transcript(self) -> bytes:
        return (
            self.initiator_nonce + self.receiver_nonce
            + self.received_pub_bytes_from_initiator.public_bytes_raw()
            + self.receiver_public_key_X255.public_bytes_raw()
            + self.decrypted_initiator_kem_pk + self.kem_ct
        )
        
    def create_AESGCM_function(self):
        try:
            with metrics.measure_cpu("hkdf_ike_key"):
                ike_key_sender = HKDF(
                    algorithm=hashes.SHA384(),
                    length=32,
                    salt = self.initiator_nonce + self.receiver_nonce,
                    info=b"IKEv2-SK-Protection-Quantique"
                ).derive(self.sk_classic)

            self.aesgcm_algo = AESGCM(ike_key_sender)

        except Exception as e:
            self.logger.error(e)
            raise e

    def hybride_msg_create(self):
        try:
            self.sk_hybrid = self.sk_classic + self.kem_secret

            with metrics.measure_cpu("hkdf_session_keys"):
                session_key_a2b = HKDF(
                    algorithm=hashes.SHA384(),
                    length=32,
                    salt = self.initiator_nonce + self.receiver_nonce,
                    info=b"IKEv2-Hybrid-AES256-PQ-A2B"
                ).derive(self.sk_hybrid)

                session_key_b2a = HKDF(
                    algorithm=hashes.SHA384(),
                    length=32,
                    salt = self.initiator_nonce + self.receiver_nonce,
                    info=b"IKEv2-Hybrid-AES256-PQ-B2A"
                ).derive(self.sk_hybrid)

            self.aesgcm_prepare_function = AESGCM(session_key_b2a)  # récepteur -> initiateur
            self.aesgcm_decode_function = AESGCM(session_key_a2b)   # décrypte les messages de l'initiateur

        except Exception as e:
            self.logger.error(e)
            raise e

    def identity_proof_check_recv(self, packet: dict) -> None:
        try:
            nonce_auth = bytes.fromhex(packet["nonce"])
            ciphertext_auth = bytes.fromhex(packet["ciphertext"])

            with metrics.measure_cpu("aesgcm_decrypt_auth"):
                payload_auth = self.aesgcm_algo.decrypt(nonce_auth, ciphertext_auth, AUTH_AAD)

            recu_id = payload_auth[:-SHA384_LEN]
            recu_proof = payload_auth[-SHA384_LEN:]

            with metrics.measure_cpu("hmac_sha384_verify"):
                expected_proof = hmac.new(self.PSK, recu_id + self._build_transcript(), hashlib.sha384).digest()

            if not hmac.compare_digest(recu_proof, expected_proof):
                raise ValueError("Échec d'authentification de l'initiateur")

            self.peer_id = recu_id
            self.logger.info(f"Initiateur authentifié : {recu_id.decode('utf-8')}")

        except Exception as e:
            self.logger.error(e)
            raise e

    def identity_proof_check_send(self) -> bytes:
        try:
            transcript = self._build_transcript()

            with metrics.measure_cpu("hmac_sha384_proof"):
                proof = hmac.new(self.PSK, self.ID + transcript, hashlib.sha384).digest()

            nonce_auth = os.urandom(12)
            with metrics.measure_cpu("aesgcm_encrypt_auth"):
                ciphertext_auth = self.aesgcm_algo.encrypt(nonce_auth, self.ID + proof, AUTH_AAD)

            self.logger.info("Proof d'identité du répondeur généré")

            packet = {
                "type" : "IKE_AUTH",
                "nonce" : nonce_auth.hex(),
                "ciphertext" : ciphertext_auth.hex()
            }
            return json.dumps(packet).encode("utf-8")

        except Exception as e:
            self.logger.error(e)
            raise e

    def prepare_encode_packet(self, message: str) -> str:
        try:
            seq = self.seq_msg
            AAD_MSG = f"app_msg:{seq}".encode()

            uniq_nonce = os.urandom(12)

            with metrics.measure_cpu("aesgcm_encrypt_msg"):
                ciphertext_msg = self.aesgcm_prepare_function.encrypt(
                    nonce=uniq_nonce,
                    data=message.encode("utf-8"),
                    associated_data=AAD_MSG
                )

            self.seq_msg += 1  # incrémenté APRÈS l'envoi effectif

            packet = {
                "type" : "app_msg",
                "seq" : seq,
                "nonce" : uniq_nonce.hex(),
                "ciphertext" : ciphertext_msg.hex()
            }
            return json.dumps(packet)

        except Exception as e:
            self.logger.error(e)
            raise e

    def decode_packet(self, packet: dict):
        try:
            seq = packet["seq"]
            AAD_MSG = f"app_msg:{seq}".encode()

            nonce_recu = bytes.fromhex(packet["nonce"])
            ciphertext_recu = bytes.fromhex(packet["ciphertext"])

            if seq <= self.last_seq_recv:
                self.logger.critical(
                    f"Paquet rejoué détecté (seq={seq} <= {self.last_seq_recv})"
                )
                return None

            with metrics.measure_cpu("aesgcm_decrypt_msg"):
                message_dechiffre = self.aesgcm_decode_function.decrypt(
                    nonce=nonce_recu,
                    data=ciphertext_recu,
                    associated_data=AAD_MSG
                )

            self.last_seq_recv = seq
            self.logger.info(f"Dechiffrement successfull {packet} -> {message_dechiffre}")
            return message_dechiffre.decode("utf-8")

        except Exception as e:
            self.logger.error(f"❌ Échec du déchiffrement : {e}")
            return None