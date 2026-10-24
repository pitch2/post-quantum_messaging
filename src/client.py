import os
import zmq
import json
import sqlite3
import logging

class network_client:
    def __init__(self):
        self.context = zmq.Context()
        self.socket = self.context.socket(zmq.PAIR)

    def configurator(self):
        self.socket.bind("tcp://*:5555")

