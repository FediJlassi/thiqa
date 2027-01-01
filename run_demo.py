"""Lance toute la démonstration : python run_demo.py   (Ctrl+C pour arrêter)"""
import os
import subprocess
import sys
import time

from detection.sim_model import train
from simulator.generate import generate

SERVICES = [("API CAMARA", "api.main:app", 8001), ("Banque", "bank.app:app", 8002),
            ("Tableau de bord", "dashboard.app:app", 8003)]

generate()      # les dates sont relatives à maintenant
try:
    train()
except ImportError as error:
    print(f"Forêt aléatoire indisponible, le tableau de bord utilise les règles : {error}")
processes = []
try:
    for _, app, port in SERVICES:
        processes.append(subprocess.Popen(
            [sys.executable, "-m", "uvicorn", app, "--port", str(port), "--log-level", "warning"]))
    time.sleep(3)
    if any(p.poll() is not None for p in processes):
        sys.exit("Un service n'a pas démarré : un port 8001-8003 est sans doute déjà occupé.")
    for name, _, port in SERVICES:
        print(f"{name:16} http://localhost:{port}" + ("/docs" if port == 8001 else ""))
    print("Téléphone        http://localhost:8002/phone")
    while all(p.poll() is None for p in processes):
        time.sleep(1)
except KeyboardInterrupt:
    pass
finally:
    for process in processes:
        process.terminate()
