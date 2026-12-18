# Rasp GUI

Pannello web per eseguire strumenti di rete su un Raspberry Pi.
Accesso protetto da login (password creata al primo accesso e salvata solo
sul dispositivo) e connessione HTTPS.

Include già **Disconnect** (isola temporaneamente un dispositivo dalla LAN
tramite ARP poisoning e ripristina la connessione allo stop) e **Dispositivi in
rete** (elenca gli host collegati con IP, MAC e nome, senza modificare nulla).

## Come funziona

- Backend FastAPI che espone una piccola API REST + streaming dei log via SSE.
- Frontend statico (nessun build step) servito dallo stesso processo.
- Ogni strumento è un modulo Python in `app/tools/` con una definizione
  dichiarativa: la GUI genera automaticamente il form.
- Login con sessione in cookie firmato (HttpOnly, SameSite=Lax, `Secure` in
  HTTPS). La password è salvata sul dispositivo come hash PBKDF2-SHA256
  (600.000 iterazioni + salt), mai in chiaro e mai nel codice.
- HTTPS con certificato self-signed generato in fase di installazione e
  redirect automatico da HTTP a HTTPS.
- Il servizio systemd gira come **root**, necessario per inviare pacchetti raw.

```
rasp-gui/
├── app/
│   ├── main.py            # API, streaming, auth, redirect HTTPS
│   ├── auth.py            # credenziali, hash password, token di sessione
│   ├── jobs.py            # avvio/stop processi, buffer log
│   ├── registry.py        # Tool/Field, scoperta automatica
│   └── tools/
│       ├── disconnect.py   # definizione dello strumento Disconnect
│       └── scan_network.py # definizione dello strumento Dispositivi in rete
├── scripts/
│   ├── disconnect.py       # script ARP eseguito sul Pi
│   └── scan_network.py     # scansione ARP e risoluzione nomi
├── static/                # interfaccia web
├── deploy/install.sh      # installazione come servizio systemd
└── requirements.txt
```

Dati salvati sul dispositivo, fuori dal repository:

| Percorso | Contenuto |
| --- | --- |
| `/var/lib/rasp-gui/auth.json` | utente, salt e hash PBKDF2 della password (0600) |
| `/var/lib/rasp-gui/secret` | chiave per firmare i cookie di sessione (0600) |
| `/etc/rasp-gui/tls/cert.pem`, `key.pem` | certificato e chiave HTTPS (key 0600) |

## Installazione sul Raspberry Pi

Dal tuo computer:

```bash
rsync -av --exclude .venv --exclude __pycache__ \
  ./ utente@<ip-del-pi>:~/rasp-gui/
```

Poi sul Pi:

```bash
ssh utente@<ip-del-pi>
cd ~/rasp-gui
sudo ./deploy/install.sh
```

Apri **https://&lt;ip-del-pi&gt;:8443**. Il vecchio indirizzo HTTP sulla porta
8080 reindirizza automaticamente a HTTPS.

Al primo accesso la GUI chiede di creare nome utente e password; viene salvato
solo l'hash sul Pi. Dalle schermate successive si accede con quelle credenziali.

Porte personalizzate:

```bash
sudo HTTPS_PORT=9443 HTTP_REDIRECT_PORT=8080 ./deploy/install.sh
# per disattivare il redirect HTTP: HTTP_REDIRECT_PORT=0
```

## HTTPS e certificato

Il certificato è **self-signed** (generato sul Pi con `openssl`, validità 825
giorni) e contiene hostname, `hostname.local`, `localhost`, `127.0.0.1` e gli
IP del Pi rilevati all'installazione. La prima volta il browser mostra un
avviso di sicurezza: scegli "Avanzate" → "Procedi". È normale per un
certificato non emesso da una CA pubblica.

Per evitare l'avviso puoi rendere il certificato attendibile sui tuoi
dispositivi. Esempio su macOS (fiducia a livello utente, valida per Safari e
Chrome; dopo l'aggiunta ricarica o riavvia il browser):

```bash
ssh utente@<ip-del-pi> "sudo cat /etc/rasp-gui/tls/cert.pem" > rasp-gui-cert.pem
security add-trusted-cert -r trustRoot -p ssl \
  -k ~/Library/Keychains/login.keychain-db rasp-gui-cert.pem
```

In alternativa si può fare doppio clic sul file `.pem`/`.crt`, aprirlo in
Accesso Portachiavi e impostare "Fidati sempre". Per rimuoverlo:
`security remove-trusted-cert rasp-gui-cert.pem`.

Su iOS/Android si installa come profilo/certificato CA nelle impostazioni.

- Se cambia l'IP del Pi rigenera il certificato:
  `sudo rm -rf /etc/rasp-gui/tls && sudo ./deploy/install.sh`
- Per usare un certificato tuo (es. Let's Encrypt con un dominio) sostituisci
  `/etc/rasp-gui/tls/cert.pem` e `key.pem` (chiave con permessi 600) e
  riavvia il servizio.

## Accesso e sicurezza

- Al primo accesso la password viene creata dalla GUI (minimo 8 caratteri).
- Sessione: cookie `raspgui_session` firmato con HMAC-SHA256, durata 7 giorni,
  `HttpOnly`, `SameSite=Lax` e `Secure` quando la connessione è HTTPS.
- Dopo 5 tentativi di login falliti in 5 minuti da stesso IP: blocco temporaneo.
- Pulsante **Esci** nell'intestazione per chiudere la sessione.
- Password dimenticata: dal Pi esegui
  `sudo rm /var/lib/rasp-gui/auth.json && sudo systemctl restart rasp-gui`;
  al prossimo accesso verrà richiesto di crearne una nuova (le sessioni
  precedenti vengono invalidate).
- La GUI esegue strumenti come root: tienila sulla LAN, non esporla su
  Internet senza una VPN o un reverse proxy con autenticazione.

## Aggiornare il codice

```bash
rsync -av --exclude .venv --exclude __pycache__ \
  ./ utente@<ip-del-pi>:~/rasp-gui/
ssh utente@<ip-del-pi> 'sudo systemctl restart rasp-gui'
```

## Sviluppo locale

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn app.main:app --reload
```

In sviluppo senza root i dati di login vanno in
`~/.local/state/rasp-gui` (sovrascrivibile con `RASPGUI_DATA_DIR`).
Per ripartire da zero cancella quella directory.

Nota: su macOS i tool che usano pacchetti raw (Disconnect, Dispositivi in
rete) richiedono `sudo`; se il server non gira come root lo strumento termina
con un errore visibile nel log.

## Aggiungere un nuovo strumento

Bastano due file, senza toccare il resto dell'app.

**1. Lo script da eseguire** (es. `scripts/ping_host.py`):

```python
#!/usr/bin/env python3
import argparse, subprocess

ap = argparse.ArgumentParser()
ap.add_argument("host")
args = ap.parse_args()
subprocess.run(["ping", "-c", "4", args.host], check=False)
```

**2. La definizione** (es. `app/tools/ping_host.py`):

```python
from pathlib import Path
from ..registry import Field, Tool

ROOT = Path(__file__).resolve().parents[2]

def build(args):
    return ["/usr/bin/python3", "-u", str(ROOT / "scripts" / "ping_host.py"), args["host"]]

TOOL = Tool(
    id="ping",
    name="Ping",
    description="Esegue 4 ping verso un host.",
    icon="terminal",                 # unplug | terminal | chip | network
    fields=[
        Field(name="host", label="Host", placeholder="192.168.1.10"),
    ],
    command=build,
)
```

Al riavvio del servizio lo strumento compare automaticamente nella home.
I campi supportano `text`, `number`, `select` e `checkbox`, più `help`,
`placeholder`, `min`, `max`, `step`, `default`, `required` e un
`validator(value) -> errore | None` per validazioni custom.

## Gestione del servizio

```bash
sudo systemctl status rasp-gui
sudo systemctl restart rasp-gui
journalctl -u rasp-gui -f
```

## Note sullo strumento Disconnect

- Funziona solo su reti che amministri.
- Isola il traffico che passa dal gateway; il traffico diretto verso altri
  host della stessa subnet può continuare a funzionare.
- Allo stop (o alla fine della durata) le mappature ARP vengono ripristinate:
  la connessione del dispositivo torna da sola in pochi secondi.
- Se il dispositivo ha ARP statico o è su un'altra VLAN/AP può non funzionare.
- Il Pi deve essere sulla stessa LAN del dispositivo (via cavo è più affidabile
  del Wi-Fi).

## Note sullo strumento Dispositivi in rete

- Esegue una scansione ARP della subnet dell'interfaccia (reti più ampie di
  una /22 vengono limitate alla /24 del Pi) e non invia traffico di disturbo.
- I nomi vengono cercati in parallelo con: mDNS/Bonjour (query PTR inversa e
  scoperta dei servizi più comuni: AirPlay, Google Cast, Spotify, Home
  Assistant, stampanti, ecc.), SSDP/UPnP (legge `friendlyName`/`modelName`),
  NetBIOS (Node Status) e DNS inverso del resolver di sistema. La casella
  "Risolvi i nomi" si può disattivare per velocizzare.
- In output: IP, NOME e MAC, con il Pi evidenziato come `(questo Pi)`. I nomi
  non trovati compaiono come `sconosciuto`.
- Dispositivi con firewall che bloccano ARP/ICMP o su VLAN/AP con isolamento
  client potrebbero non comparire o non rispondere alla risoluzione nomi.
- L'interfaccia è facoltativa: se lasciata vuota usa quella della route di
  default (di solito `eth0`); si può forzare (es. `wlan0`).
