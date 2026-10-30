# Basics import
import logging
import os

_LOG_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs")


def setup_logger(name: str) -> logging.Logger:
    """Crée (ou récupère) un logger nommé, qui écrit dans src/logs/<name>.log.

    Tous les niveaux (DEBUG, INFO, WARNING, ERROR, CRITICAL) sont écrits.
    """
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger

    os.makedirs(_LOG_DIR, exist_ok=True)
    handler = logging.FileHandler(os.path.join(_LOG_DIR, f"{name}.log"), encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname).1s] %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    return logger
