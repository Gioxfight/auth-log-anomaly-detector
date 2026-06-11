"""Genera un auth.log sintetico con attacchi noti iniettati.

Uso:
    python fixtures/generate_log.py > fixtures/sample_auth.log

Il seed fisso rende l'output identico a ogni esecuzione, cosi' i test
possono contare su numeri esatti: 30 brute force, 1 login notturno,
1 sudo anomalo.
"""
import random
from datetime import datetime, timedelta

random.seed(42)

HOST = "webserver"
DAY = datetime(2026, 6, 11)

USERS = ["giovanni", "anna", "marco"]
INTERNAL_IPS = [f"10.0.0.{n}" for n in range(2, 12)]
SUDO_USERS = ["giovanni", "marco"]  # anna non usa mai sudo: servira' da baseline
SUDO_CMDS = ["/usr/bin/apt update", "/usr/bin/systemctl status nginx"]
ATTACKER_IP = "203.0.113.66"

events = []


def ssh_event(ts, outcome, user, ip):
    pid = random.randint(1000, 9999)
    port = random.randint(40000, 60000)
    line = (f"{ts:%b %d %H:%M:%S} {HOST} sshd[{pid}]: "
            f"{outcome} password for {user} from {ip} port {port} ssh2")
    events.append((ts, line))


def sudo_event(ts, user, cmd):
    line = (f"{ts:%b %d %H:%M:%S} {HOST} sudo:   {user} : "
            f"TTY=pts/0 ; PWD=/home/{user} ; COMMAND={cmd}")
    events.append((ts, line))


# 1. Rumore di fondo: ~200 login legittimi in orario di lavoro (8-18)
for _ in range(200):
    ts = DAY + timedelta(seconds=random.randint(8 * 3600, 18 * 3600))
    user = random.choice(USERS)
    if random.random() < 0.9:
        ssh_event(ts, "Accepted", user, random.choice(INTERNAL_IPS))
    else:
        ssh_event(ts, "Failed", user, random.choice(INTERNAL_IPS))

# 2. Sudo legittimi, solo dagli utenti che lo usano abitualmente
for _ in range(15):
    ts = DAY + timedelta(seconds=random.randint(8 * 3600, 18 * 3600))
    sudo_event(ts, random.choice(SUDO_USERS), random.choice(SUDO_CMDS))

# --- ATTACCHI INIETTATI ---

# A1. Brute force: 30 fallimenti dallo stesso IP in ~60 secondi
start = DAY + timedelta(hours=14, minutes=23)
for i in range(30):
    ts = start + timedelta(seconds=i * 2)
    ssh_event(ts, "Failed", random.choice(["root", "admin", "oracle"]), ATTACKER_IP)

# A2. Login riuscito alle 03:07 di notte
ssh_event(DAY + timedelta(hours=3, minutes=7), "Accepted", "marco", "10.0.0.99")

# A3. Sudo da un utente che non lo usa mai, verso una shell
sudo_event(DAY + timedelta(hours=16, minutes=41), "anna", "/bin/bash")

# A4. Utenza dormiente: 'backup' si logga, poi silenzio per 41 giorni, poi rieccolo
ssh_event(DAY - timedelta(days=41), "Accepted", "backup", "10.0.0.50")
ssh_event(DAY + timedelta(hours=15, minutes=30), "Accepted", "backup", "10.0.0.50")

# Output cronologico, come un log vero
for ts, line in sorted(events, key=lambda e: e[0]):
    print(line)


