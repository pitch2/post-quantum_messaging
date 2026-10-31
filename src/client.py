# Basics import
import os
import sys
import asyncio


# Libs
from utils.network import Network_layer
from utils.colors import *
import utils.logger as lgr

# Extenals libs
from prompt_toolkit import PromptSession
from prompt_toolkit.completion import WordCompleter

# FIX
def run_async(coro):
    if sys.platform == "win32" and hasattr(asyncio, "Runner"):
        with asyncio.Runner(loop_factory=asyncio.SelectorEventLoop) as runner:
            return runner.run(coro)
    elif sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
        return asyncio.run(coro)
    else:
        return asyncio.run(coro)

class UI_layer:
    def __init__(self):
        self.logger = lgr.setup_logger("client")
        self.debug = True
        self.initiator = False
        self.role_str = ""
        self.network_message = Network_layer(debug=self.debug)

    def create_header(self):
        self.logger.info("Start session")
        print(orange("="*80))
        print(orange(" "*5 + "Messagerie Post-Quantique"))
        print(orange("="*80))

    def create_session(self):
        while True:
            reponse = input(orange("Êtes-vous l'initiateur ? (Oui/Non) : ")).strip().lower()
            self.logger.info(f"Initiator : {reponse}")
            if reponse in ("oui", "o", "yes"):
                self.initiator = True
                return True
            elif reponse in ("non", "n", "no"):
                self.initiator = False
                return True
            else:
                print(orange("Réponse invalide, réessayez."))

    def begin_banner(self):
        print(orange("="*80))
        if self.initiator:
            print(orange(" "*5 + "Vous êtes l'initiateur de la conversation"))
            self.role_str = "Initiator"
        else:
            print(orange(" "*5 + "Vous n'êtes pas l'initiateur de la conversation (vous devez attendre)"))
            self.role_str = "Repondeur"
        print(orange("="*80))

    async def start_service(self) -> None:
        try:
            self.logger.debug("Start service")
            self.create_header()
            self.create_session()
            self.begin_banner()


            await self.network_message.start(is_initiator=self.initiator)

        except Exception as e:
            import traceback
            print(orange("Une erreur est survenue :"))
            traceback.print_exc()
        finally:
            input(orange("Appuyez sur Entrée pour fermer..."))

Client = UI_layer()
run_async(Client.start_service())