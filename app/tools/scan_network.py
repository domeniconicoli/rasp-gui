from __future__ import annotations

import re
import sys
from pathlib import Path

from ..registry import Field, Tool

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "scan_network.py"
VENV_PYTHON = ROOT / ".venv" / "bin" / "python"


def _python() -> str:
    return str(VENV_PYTHON) if VENV_PYTHON.exists() else sys.executable


def _valid_iface(value):
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", str(value)):
        return "Nome interfaccia non valido (es. eth0, wlan0)."
    return None


def build(args):
    command = [_python(), "-u", str(SCRIPT)]
    if args.get("iface"):
        command += ["--iface", str(args["iface"])]
    if not args.get("resolve", True):
        command += ["--no-names"]
    return command


TOOL = Tool(
    id="scan_network",
    name="Dispositivi in rete",
    description=(
        "Elenca tutti i dispositivi collegati alla rete locale con IP, MAC e "
        "nome: scopre gli host via ARP e risolve i nomi con mDNS, NetBIOS, "
        "DNS e UPnP. Non modifica nulla nella rete."
    ),
    icon="network",
    fields=[
        Field(
            name="iface",
            label="Interfaccia di rete",
            required=False,
            default=None,
            placeholder="automatica",
            help="Solo se la rilevazione automatica non funziona (es. eth0).",
            validator=_valid_iface,
        ),
        Field(
            name="resolve",
            label="Risolvi i nomi dei dispositivi",
            type="checkbox",
            required=False,
            default=True,
            help="Cerca i nomi con mDNS, NetBIOS, DNS e UPnP (qualche secondo in più).",
        ),
    ],
    command=build,
    single_instance=True,
)
