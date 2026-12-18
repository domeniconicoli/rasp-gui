from __future__ import annotations

import ipaddress
import re
import sys
from pathlib import Path

from ..registry import Field, Tool

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "disconnect.py"
VENV_PYTHON = ROOT / ".venv" / "bin" / "python"


def _python() -> str:
    return str(VENV_PYTHON) if VENV_PYTHON.exists() else sys.executable


def _valid_ip(value):
    try:
        ipaddress.IPv4Address(str(value))
    except ValueError:
        return "Inserisci un indirizzo IPv4 valido (es. 192.168.1.50)."
    return None


def _valid_iface(value):
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", str(value)):
        return "Nome interfaccia non valido (es. eth0, wlan0)."
    return None


def _number(value):
    return f"{float(value):g}"


def build(args):
    command = [_python(), "-u", str(SCRIPT), str(args["target"])]
    if args.get("interval") is not None:
        command += ["--interval", _number(args["interval"])]
    if args.get("duration"):
        command += ["--duration", _number(args["duration"])]
    if args.get("iface"):
        command += ["--iface", str(args["iface"])]
    return command


TOOL = Tool(
    id="disconnect",
    name="Disconnect",
    description=(
        "Isola temporaneamente un dispositivo dalla LAN falsificando le "
        "risposte ARP. Allo stop le mappature vengono ripristinate e la "
        "connessione torna da sola."
    ),
    icon="unplug",
    fields=[
        Field(
            name="target",
            label="IP del dispositivo",
            placeholder="192.168.1.50",
            help="L'indirizzo del dispositivo da disconnettere.",
            validator=_valid_ip,
        ),
        Field(
            name="duration",
            label="Durata (secondi)",
            type="number",
            required=False,
            default=None,
            placeholder="∞ fino allo stop",
            min=1,
            max=86400,
            step=1,
            help="Lascia vuoto per tenere il dispositivo offline finché non premi Stop.",
        ),
        Field(
            name="interval",
            label="Intervallo ARP (secondi)",
            type="number",
            required=False,
            default=1.5,
            min=0.2,
            max=60,
            step=0.1,
            help="Ogni quanto inviare i pacchetti ARP. Il valore predefinito va bene.",
        ),
        Field(
            name="iface",
            label="Interfaccia di rete",
            required=False,
            default=None,
            placeholder="automatica",
            help="Solo se la rilevazione automatica non funziona (es. eth0).",
            validator=_valid_iface,
        ),
    ],
    command=build,
    confirm=(
        "Il dispositivo perderà la connessione di rete mentre lo strumento è "
        "attivo. Usalo solo su reti che amministri."
    ),
    single_instance=True,
)
