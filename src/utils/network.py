# Basics import
import os
import json
import asyncio
import zmq
import zmq.asyncio


class Network_layer:
    def __init__(self):
        self.current_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.context = zmq.asyncio.Context()
        self.socket = self.context.socket(zmq.PAIR)
        self.my_id = os.urandom(4).hex().encode()

    async def start(self, is_initiator: bool, port: int = 5555):
        if is_initiator:
            self.socket.connect(f"tcp://127.0.0.1:{port}")
            print(f"[{self.my_id.decode()}] Connecté sur le port {port}")
        else:
            self.socket.bind(f"tcp://*:{port}")
            print(f"[{self.my_id.decode()}] En écoute sur le port {port}")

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
