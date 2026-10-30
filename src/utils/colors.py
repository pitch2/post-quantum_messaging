ORANGE = "\033[38;5;208m"
GRAY = "\033[38;5;245m"
RESET = "\033[0m"

def orange(text: str) -> str:
    """Retourne le texte en orange (les messages resteront non colorés)."""
    return f"{ORANGE}{text}{RESET}"

def gris(text: str) -> str:
    """Retourne le texte en gris (les messages resteront non colorés)."""
    return f"{GRAY}{text}{RESET}"