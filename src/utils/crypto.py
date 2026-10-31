# Internal libs
import os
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

class Crypto_layer_initiator():
    def __init__(self, debug):
        self.debug = debug
        self.logger = lgr.setup_logger("client")
        
        self.sk_classic = None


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


    # HandCheck part #

    def INIT_gen_initiator_create(self) -> bytes:
        try:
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

            self.sk_classic = self.initiator_private_key_X255.exchange(self.receiver_public_key)

            if self.debug:
                print(gris(f"Votre sk_classic est : {self.sk_classic}"))

            self.logger.warning(f"sk_classic de l'initiateur : {self.sk_classic}")

        except Exception as e: 
            self.logger.error(e)
            raise e 

    def create_IKE_INTERN_init(self) -> bytes:
        try:
            self.initiator_pk, self.initiator_sk = Kyber768.keygen()
            self.create_AESGCM_function()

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

    def create_AESGCM_function(self):
        try:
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


class Crypto_layer_receiver():
    def __init__(self, debug):
        self.debug = debug
        self.logger = lgr.setup_logger("client")

        self.sk_classic = None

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

        #Algo
        self.aesgcm_algo = None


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

            self.sk_classic = self.receiver_private_key_X255.exchange(self.received_pub_bytes_from_initiator)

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


    def process_IKE_INTERN_rcv(self, packet:json):
        try:
            self.nonce_aes_initiator = bytes.fromhex(packet["nonce"])
            self.encrypted_key_ike_initiator = bytes.fromhex(packet["ciphertext"])

            self.decrypted_initiator_kem_pk = self.aesgcm_algo.decrypt(self.nonce_aes_initiator, self.encrypted_key_ike_initiator, associated_data=b"IKE_INTERMEDIATE")

            if self.debug:
                print(gris(f"\n \
                - IKE_INTERMEDIATE - \n \
                Le nonce AES : {self.nonce_aes_initiator} \
                "
                ))

            self.logger.debug(f"La clé public ML-KEM (initiateur): {self.encrypted_key_ike_initiator.hex()}")
        
        except Exception as e:
            self.logger.error(e)
            raise e
        
    def create_AESGCM_function(self):
        try:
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


        

        

