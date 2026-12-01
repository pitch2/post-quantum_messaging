# Test unique non interactif : handshake complet + un message dans chaque sens, puis exit.
# Utilisation :
#   docker compose run --rm -T repondeur  python test_unique.py
#   docker compose run --rm -T initiateur python test_unique.py
# Sortie : "TEST_OK" et code 0 si tout passe.
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from utils.network import Network_layer

TEST_MSG = "Message de test unique (auto)"


async def main() -> int:
    role = os.environ.get("ROLE", "repondeur").strip().lower()
    peer = os.environ.get("PEER_HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5555"))
    is_initiator = role in ("initiateur", "initiator", "i")

    net = Network_layer(debug=False)

    # --- Handshake complet ---
    if is_initiator:
        net.socket.connect(f"tcp://{peer}:{port}")
        await net.initiator_handcheck_pipeline()
        net.crypto = net.init_crypto
    else:
        net.socket.bind(f"tcp://*:{port}")
        await net.receiver_handcheck_pipeline()
        net.crypto = net.recv_crypto

    net.crypto.hybride_msg_create()
    print(f"[{role}] Clés de session établies")

    # --- Un message dans chaque sens ---
    if is_initiator:
        await net.socket.send_string(net.crypto.prepare_encode_packet(TEST_MSG))
        packet = json.loads(await net.socket.recv_string())
        recu = net.crypto.decode_packet(packet)
        print(f"[initiateur] Reçu : {recu!r}")
        ok = recu == f"RECU OK -> {TEST_MSG}"
    else:
        packet = json.loads(await net.socket.recv_string())
        recu = net.crypto.decode_packet(packet)
        print(f"[repondeur] Reçu : {recu!r}")
        await net.socket.send_string(
            net.crypto.prepare_encode_packet(f"RECU OK -> {TEST_MSG}")
        )
        ok = recu == TEST_MSG

    print("TEST_OK" if ok else "TEST_FAIL")
    return 0 if ok else 1


sys.exit(asyncio.run(main()))
