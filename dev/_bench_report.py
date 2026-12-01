# Bench rapport : octets par paquet + temps CPU par opération crypto.
# Usage : python dev/_bench_report.py [n_handshakes] [n_messages]
# Ecrit bench/results.json et affiche les tableaux.
import asyncio
import json
import os
import platform
import socket as pysock
import sys
import time

sys.stdout.reconfigure(encoding='utf-8', errors='replace')
sys.path.insert(0, 'src')

import zmq
import zmq.asyncio

from utils.network import Network_layer
from utils.metrics import metrics

N_HANDSHAKES = int(sys.argv[1]) if len(sys.argv) > 1 else 30
N_MESSAGES = int(sys.argv[2]) if len(sys.argv) > 2 else 30


def free_port() -> int:
    with pysock.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def run_pair_handshake(ctx, i):
    """Une session complète initiateur/récepteur sur un port unique."""
    port = free_port()
    initiator = Network_layer(debug=False)
    receiver = Network_layer(debug=False)
    initiator.socket = ctx.socket(zmq.PAIR)
    receiver.socket = ctx.socket(zmq.PAIR)
    initiator.socket.connect(f"tcp://127.0.0.1:{port}")
    receiver.socket.bind(f"tcp://*:{port}")

    results = await asyncio.gather(
        initiator.initiator_handcheck_pipeline(),
        receiver.receiver_handcheck_pipeline(),
        return_exceptions=True,
    )
    errs = [r for r in results if isinstance(r, Exception)]
    if errs:
        raise errs[0]

    # Dérivation des clés de session (comme start())
    initiator.crypto = initiator.init_crypto
    initiator.crypto.hybride_msg_create()
    receiver.crypto = receiver.recv_crypto
    receiver.crypto.hybride_msg_create()

    # Échanges de messages (aller-retour), taille de texte fixe
    texte = "B" * 100
    for _ in range(N_MESSAGES):
        pa, pb = initiator.crypto.prepare_encode_packet(texte), None
        await initiator.socket.send_string(pa)
        await receiver.socket.send_string(receiver.crypto.prepare_encode_packet(texte))
        recv_b = await receiver.socket.recv_string()
        recv_a = await initiator.socket.recv_string()
        initiator.crypto.decode_packet(json.loads(recv_b))
        receiver.crypto.decode_packet(json.loads(recv_a))

    initiator.socket.close()
    receiver.socket.close()
    return initiator


async def main():
    ctx = zmq.asyncio.Context()
    metrics.enable()

    # --- Session 1 : octets par type de paquet (une session, comptage par les 2 sens) ---
    metrics.reset()
    await run_pair_handshake(ctx, 0)
    packets_summary = metrics.packets_summary()

    # --- Sessions suivantes : temps CPU des opérations crypto ---
    metrics.reset()
    t0 = time.perf_counter()
    for i in range(N_HANDSHAKES):
        await run_pair_handshake(ctx, i)
    total_s = time.perf_counter() - t0
    cpu_summary = metrics.cpu_summary()

    meta = {
        "date": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "processor": platform.processor(),
        "n_handshakes": N_HANDSHAKES,
        "n_messages_per_handshake": N_MESSAGES,
        "wall_total_s": round(total_s, 3),
    }

    print("Banc :", json.dumps(meta))

    # --- Tableaux ---
    print("=== OCTETS ECHANGES PAR TYPE DE PAQUET (1 session, les 2 sens) ===")
    print(f"{'Type':<28}{'Nb paquets':<12}{'Octets':<10}{'Moyen':<10}")
    total_bytes = 0
    for label, s in packets_summary.items():
        avg = s["bytes"] / s["count"]
        total_bytes += s["bytes"]
        print(f"{label:<28}{s['count']:<12}{s['bytes']:<10}{avg:<10.1f}")
    print(f"{'TOTAL session':<28}{'':<12}{total_bytes:<10}")

    print("\n=== TEMPS CPU PAR OPERATION CRYPTO (%d sessions) ===" % N_HANDSHAKES)
    print(f"{'Operation':<28}{'Appels':<10}{'Mediane (ms)':<15}{'p95 (ms)':<12}{'Total (ms)':<12}")
    for label, s in cpu_summary.items():
        print(f"{label:<28}{s['calls']:<10}{s['median_ms']:<15}{s['p95_ms']:<12}{s['total_ms']:<12}")

    ctx.term()


asyncio.run(main())
