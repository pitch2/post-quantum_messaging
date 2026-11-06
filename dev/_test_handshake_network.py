# Test one-shot : handshake réseau complet + échange de messages chiffrés A2B et B2A
import asyncio
import sys

sys.stdout.reconfigure(encoding='utf-8', errors='replace')
sys.path.insert(0, 'src')

import zmq
import zmq.asyncio

from utils.network import Network_layer


async def main():
    ctx = zmq.asyncio.Context()

    initiator = Network_layer(debug=False)
    receiver = Network_layer(debug=False)

    # Sockets inproc (même API send/recv que tcp)
    initiator.socket = ctx.socket(zmq.PAIR)
    receiver.socket = ctx.socket(zmq.PAIR)
    initiator.socket.connect("inproc://handshake")
    receiver.socket.bind("inproc://handshake")

    # --- Handshake complet ---
    results = await asyncio.gather(
        initiator.initiator_handcheck_pipeline(),
        receiver.receiver_handcheck_pipeline(),
        return_exceptions=True,
    )
    errors = [r for r in results if isinstance(r, Exception)]
    if errors:
        for e in errors:
            print(f"ERREUR handshake : {type(e).__name__}: {e}")
        raise SystemExit(1)

    print("--- Handcheck OK ---")

    # --- Dérivation des clés de session, comme le fait start() ---
    initiator.crypto = initiator.init_crypto
    receiver.crypto = receiver.recv_crypto
    initiator.crypto.hybride_msg_create()
    receiver.crypto.hybride_msg_create()

    # --- Message Alice -> Bob (seq embarqué, AAD authentifié) ---
    packet_a2b = initiator.crypto.prepare_encode_packet("Salut Bob, c'est Alice")
    await initiator.socket.send_string(packet_a2b)
    packet_rcv = await receiver.socket.recv_string()
    msg_bob = receiver.crypto.decode_packet(__import__("json").loads(packet_rcv))
    print("Bob a lu :", repr(msg_bob))
    assert msg_bob == "Salut Bob, c'est Alice"

    # --- Message Bob -> Alice ---
    packet_b2a = receiver.crypto.prepare_encode_packet("Salut Alice, bien reçu !")
    await receiver.socket.send_string(packet_b2a)
    packet_rcv = await initiator.socket.recv_string()
    msg_alice = initiator.crypto.decode_packet(__import__("json").loads(packet_rcv))
    print("Alice a lu :", repr(msg_alice))
    assert msg_alice == "Salut Alice, bien reçu !"

    # --- Anti-rejeu : réinjection du même paquet -> rejeté ---
    await initiator.socket.send_string(packet_a2b)   # même seq=0, même nonce
    replay = await receiver.socket.recv_string()
    msg_replay = receiver.crypto.decode_packet(__import__("json").loads(replay))
    print("Réinjection du paquet seq=0 :", "REJETÉ (None)" if msg_replay is None else f"ACCEPTÉ ({msg_replay!r}) -> PROBLÈME")
    assert msg_replay is None

    # --- Nouveau message légitime : seq=1 passe ---
    packet_a2b_2 = initiator.crypto.prepare_encode_packet("Deuxième message")
    await initiator.socket.send_string(packet_a2b_2)
    packet_rcv = await receiver.socket.recv_string()
    msg_2 = receiver.crypto.decode_packet(__import__("json").loads(packet_rcv))
    print("Bob a lu :", repr(msg_2))
    assert msg_2 == "Deuxième message"

    print("--- Flux complet validé : réception dans les deux sens + anti-rejeu ---")


asyncio.run(main())
