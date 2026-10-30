# Internal libs
import json
import secrets

# Cryptography libs
from cryptography.hazmat.primitives.asymmetric import x25519

from utils.colors import *
import utils.logger as lgr

class Crypto_layer_initiator():
    def __init__(self, debug):
        self.debug = debug
        self.logger = lgr.setup_logger("client")


        # Initiator var
        self.initiator_private_key_X255 = ""
        self.initiator_public_key_X255 = ""

        self.initiator_nonce = secrets.token_bytes(32)
        self.initiator_public_key_X255_network = ""



    # HandCheck part
    def first_gen_initiator_create(self) -> bytes:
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
            raise e


class Crypto_layer_receiver():
    def __init__(self, debug):
        self.debug = debug
        self.logger = lgr.setup_logger("client")

        # Initiator var
        self.received_pub_bytes_from_initiator = ""
        self.received_Ni_from_initiator = ""

        # MY / Receivers var
        self.receiver_nonce = secrets.token_bytes(32)
        self.receiver_private_key_X255 = ""
        self.receiver_public_key_X255 = ""

        self.sk_classic_of_receiver = ""


    def first_get_receiver(self, packet:json) -> bytes:
        try:
            self.logger.debug("Start stock packet and generate my keys")
            # Read the data of initiator
            self.received_pub_bytes_from_initiator = x25519.X25519PublicKey.from_public_bytes(
                bytes.fromhex(packet["Initiator_public_key"])
            )
            self.received_Ni_from_initiator = bytes.fromhex(packet["Nonce_Initiator"])

            # Generate my keys
            self.receiver_private_key_X255 = x25519.X25519PrivateKey.generate()
            self.receiver_public_key_X255 = self.receiver_private_key_X255.public_key()

            self.sk_classic_of_receiver = self.receiver_private_key_X255.exchange(self.received_pub_bytes_from_initiator)

            if self.debug:
                print("")

            response_packet = {
                "type" : "IKE_SA_INIT",
                "Bob_public_key" : self.receiver_public_key_X255.public_bytes_raw().hex(), #construction direct mtn que c'est compris
                "Nonce_Bob" : self.receiver_nonce.hex()
            }

            response_packet_bytes = json.dumps(response_packet).encode('utf-8')

            if self.debug:
                print(gris(f"\n \
                    --> Les informations de l'initiateur ont été bien reçu\n \
                    Le nonce de l'initiateur est : {self.received_Ni_from_initiator} \
                    \n \n \n Vos informations : \
                        Première étape du Handcheck post-quantique: \n \
                        Votre clé public sous x25519: {self.receiver_public_key_X255} \n \
                        Et votre nonce (unique pour cette conversation): {self.receiver_nonce}"
                ))

        except Exception as e:
            raise e



        

        

