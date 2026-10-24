# Basics import
import os
import asyncio

# Libs
from utils.network import Network_layer
from utils.crypto import Crypto_layer

class UI_layer:
    def __init__(self):
        self.initiator = False
        self.role_str = ""
        self.network_message = Network_layer()

    def create_session(self):
        while True:
            reponse = input("Êtes-vous l'initiateur ? (Oui/Non) : ").strip().lower()
            if reponse in ("oui", "o", "yes"):
                self.initiator = True
                return True
            elif reponse in ("non", "n", "no"):
                self.initiator = False
                return True
            else:
                print("Réponse invalide, réessayez.")

    def begin_banner(self):
        print("="*40)
        if self.initiator:
            print(" "*20, "Vous êtes l'initiateur de la conversation")
            self.role_str = "Initiator"
        else:
            print(" "*20, "Vous n'êtes pas l'initiateur de la conversation (vous devez attendre)")
            self.role_str = "Repondeur"
        print("="*40)

    async def start_service(self) -> None:
        try:
            self.create_session()
            self.begin_banner()
            await self.network_message.start(self.initiator)
        except Exception as e:
            import traceback
            traceback.print_exc()
        finally:
            input("Appuyez sur Entrée pour fermer...")

Client = UI_layer()
asyncio.run(Client.start_service())