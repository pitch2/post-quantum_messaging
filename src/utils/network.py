# Basics import
import os
import json
import asyncio
import zmq
import zmq.asyncio

from utils.colors import *
import utils.logger as lgr
from utils.crypto import Crypto_layer_initiator, Crypto_layer_receiver


class Network_layer:
    def __init__(self, debug):
        self.logger = lgr.setup_logger("client")

        self.debug = debug
        self.init_crypto = Crypto_layer_initiator(debug = self.debug)
        self.recv_crypto = Crypto_layer_receiver(debug = self.debug)

        self.current_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.context = zmq.asyncio.Context()
        self.socket = self.context.socket(zmq.PAIR)
        self.my_id = os.urandom(4).hex().encode()


    async def initiator_handcheck_pipeline(self):
        try:
            IKE_SA_INIT_packet_send = self.init_crypto.INIT_gen_initiator_create()
            await self.socket.send(IKE_SA_INIT_packet_send)
            self.logger.info("Send first packet")

            IKE_INIT_packet_rcv = await self.socket.recv()
            IKE_INIT_packet_rcv = json.loads(IKE_INIT_packet_rcv.decode("utf-8"))
            self.logger.info(f"Second packet was received : {IKE_INIT_packet_rcv}")

            if IKE_INIT_packet_rcv["type"] == "IKE_SA_INIT":
                self.init_crypto.INIT_get_receiver(IKE_INIT_packet_rcv)

            IKE_INTERN_packet_send = self.init_crypto.create_IKE_INTERN_init()
            await self.socket.send(IKE_INTERN_packet_send)

            # --- IKE_INTERMEDIATE : réception du ct du KEM du récepteur ---
            IKE_INTERN_packet_rcv = await self.socket.recv()
            IKE_INTERN_packet_rcv = json.loads(IKE_INTERN_packet_rcv.decode("utf-8"))
            self.logger.info(f"IKE_INTERMEDIATE response received : {IKE_INTERN_packet_rcv['type']}")

            # Déchiffrement + décapsulation -> kem_secret
            self.init_crypto.process_IKE_INTERN_rcv(IKE_INTERN_packet_rcv)

            # --- IKE_AUTH : envoi du proof d'initiateur, puis vérif du proof du récepteur ---
            print(gris("Start the proof identity check"))

            await self.socket.send(self.init_crypto.identity_proof_check_send())
            self.logger.info("Send initiator proof")

            PROOF_packet_rcv = await self.socket.recv()
            PROOF_packet_rcv = json.loads(PROOF_packet_rcv.decode("utf-8"))
            self.init_crypto.identity_proof_check_rcv(PROOF_packet_rcv)

            # (la dérivation des clés de session se fait dans start(), après le handshake)
            #self.self.socket.send(IKE_SA_INIT_packet_send)

        except Exception as e:
            raise e


    async def receiver_handcheck_pipeline(self):
        try:
            # --- IKE_SA_INIT : réception des données de l'initiateur, envoi des miennes ---
            unknow_packet_rcv = await self.socket.recv()
            self.logger.debug("Receive packet for unknow step of Handcheck")

            unknow_packet_rcv = json.loads(unknow_packet_rcv.decode("utf-8"))

            if unknow_packet_rcv["type"] == "IKE_SA_INIT":
                self.logger.debug("Packet of IKE_SA_INIT")
                IKE_SA_INIT_packet_send = self.recv_crypto.process_IKE_SA_INIT_rcv(unknow_packet_rcv)
                await self.socket.send(IKE_SA_INIT_packet_send)

            # --- IKE_INTERMEDIATE : réception de la pk KEM, encapsulation, envoi du ct ---
            ike_intern_rcv_packet = await self.socket.recv()
            ike_intern_rcv_packet = json.loads(ike_intern_rcv_packet.decode("utf-8"))

            if ike_intern_rcv_packet["type"] == "IKE_INTERMEDIATE":
                self.logger.debug("Packet of IKE_INTERMEDIATE")
                KEM_ct_packet_send = self.recv_crypto.process_IKE_INTERN_rcv(ike_intern_rcv_packet)
                await self.socket.send(KEM_ct_packet_send)

            # --- IKE_AUTH : vérification du proof de l'initiateur, envoi de mon proof ---
            ike_auth_rcv_packet = await self.socket.recv()
            ike_auth_rcv_packet = json.loads(ike_auth_rcv_packet.decode("utf-8"))

            if ike_auth_rcv_packet["type"] == "IKE_AUTH":
                self.logger.debug("Packet of IKE_AUTH")
                self.recv_crypto.identity_proof_check_recv(ike_auth_rcv_packet)
                await self.socket.send(self.recv_crypto.identity_proof_check_send())

            

            self.logger.warning("Handcheck terminé (récepteur)")
        except Exception as e: 
            raise e


    async def start(self, is_initiator: bool, peer: str = "127.0.0.1", port: int = 5555):
        # Instance crypto active pour cette session (utilisée par _listen_loop / _send_loop)
        self.crypto = self.init_crypto if is_initiator else self.recv_crypto

        if is_initiator:
            self.socket.connect(f"tcp://{peer}:{port}")
            print(f"[{self.my_id.decode()}] Connecté sur le port {port}")
            ## Start handcheck sender ##
            await self.initiator_handcheck_pipeline()

        else:
            self.socket.bind(f"tcp://*:{port}")
            print(f"[{self.my_id.decode()}] En écoute sur le port {port}")
            ## Start handcheck receiver ##
            await self.receiver_handcheck_pipeline()

        # Dérivation des clés de session (POST handshake réussi)
        self.crypto.hybride_msg_create()
        print(gris("Clés de session établies - conversation ouverte"))

        await asyncio.gather(
            self._listen_loop(),
            self._send_loop()
        )


    async def _listen_loop(self):
        while True:
            packet_raw = await self.socket.recv_string()
            packet = json.loads(packet_raw)
            message = self.crypto.decode_packet(packet)
            if message is not None:
                print(f"Reçu: {message}")


    async def _send_loop(self):
        while True:
            message = await asyncio.to_thread(input, "Vous > ")
            if message.strip():
                await self.socket.send_string(self.crypto.prepare_encode_packet(message))
