# Basics import
import os
import json
import asyncio
import zmq
import zmq.asyncio

from utils.crypto import Crypto_layer_initiator, Crypto_layer_receiver
import utils.logger as lgr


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
            first_packet = self.init_crypto.first_gen_initiator_create()
            await self.socket.send(first_packet)
            self.logger.info("Send first packet")

        except Exception as e:
            raise e


    async def receiver_handcheck_pipeline(self):
        try:
            packet = await self.socket.recv()

            self.logger.debug("Receive packet")
            packet_decode = json.loads(packet.decode("utf-8"))

            if packet_decode["type"] == "IKE_SA_INIT":
                self.recv_crypto.first_get_receiver(packet_decode)

            self.logger.warning("OK OK OK")
        except Exception as e: 
            raise e


    async def start(self, is_initiator: bool, peer: str = "127.0.0.1", port: int = 5555):
        if is_initiator:
            self.socket.connect(f"tcp://{peer}:{port}")
            print(f"[{self.my_id.decode()}] Connecté sur le port {port}")
            ## Start handcheck sender##
            await self.initiator_handcheck_pipeline()
            
        else:
            self.socket.bind(f"tcp://*:{port}")
            print(f"[{self.my_id.decode()}] En écoute sur le port {port}")
            ## Start handcheck receiver##
            await self.receiver_handcheck_pipeline()

        await asyncio.gather(
            self._listen_loop(),
            self._send_loop()
        )


    async def _listen_loop(self):
        while True:
            message = await self.socket.recv_string()
            print(f"Reçu: {message}")


    async def _send_loop(self):
        while True:
            message = await asyncio.to_thread(input, "Vous > ")
            if message.strip():
                await self.socket.send_string(message)
