# Collecteur de métriques : temps CPU des opérations crypto + octets par type de paquet
import time
import copy
from contextlib import contextmanager


class Metrics:
    """Collecte légère de métriques pour le rapport de mesure.

    Toutes les méthodes sont des no-op tant que enable() n'a pas été appelé :
    l'instrumentation ne coûte rien en usage normal (production / démo).

    - measure_cpu(label)  : temps de calcul d'une opération crypto, cumulé par
      label (ex. "x25519_keygen", "mlkem768_encaps", ...)
    - record_packet(label, size) : octets et nombre de paquets par type/étape
      (ex. "IKE_SA_INIT_sent" initiateur, "IKE_SA_INIT_recv" récepteur)
    """

    def __init__(self):
        self.enabled = False
        self.cpu_times = {}   # label -> liste de durées CPU (ms)
        self.pkts = {}        # label -> {"count": n, "bytes": total}

    def enable(self):
        self.enabled = True

    def disable(self):
        self.enabled = False

    def reset(self):
        self.cpu_times.clear()
        self.pkts.clear()

    @contextmanager
    def measure_cpu(self, label: str):
        """Chronomètre une opération cryptographique.

        NB : time.process_time() sous Windows n'a qu'une résolution de ~15 ms
        (ticks GetProcessTimes), trop grossier pour des opérations de <1 ms.
        perf_counter() (sub-microseconde) est utilisé à la place : les sections
        mesurées étant purement calculatoires (aucune attente réseau), le temps
        murale mesuré est équivalent au temps CPU."""
        if not self.enabled:
            yield
            return
        t0 = time.perf_counter()
        try:
            yield
        finally:
            self.cpu_times.setdefault(label, []).append(
                (time.perf_counter() - t0) * 1000
            )

    def record_packet(self, label: str, size: int):
        if not self.enabled:
            return
        entry = self.pkts.setdefault(label, {"count": 0, "bytes": 0})
        entry["count"] += 1
        entry["bytes"] += size

    def cpu_summary(self) -> dict:
        """Par opération : nombre d'appels, médiane, p95, total (ms CPU)."""
        out = {}
        for label, ts in self.cpu_times.items():
            s = sorted(ts)
            n = len(s)
            out[label] = {
                "calls": n,
                "median_ms": round(s[n // 2], 4),
                "p95_ms": round(s[max(0, int(n * 0.95) - 1)], 4),
                "total_ms": round(sum(s), 4),
            }
        return out

    def packets_summary(self) -> dict:
        """Par type de paquet : nombre et octets cumulés."""
        return copy.deepcopy(self.pkts)


# Singleton partagé entre crypto.py et network.py
metrics = Metrics()
