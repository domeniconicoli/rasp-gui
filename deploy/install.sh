#!/usr/bin/env bash
#
# Installa Rasp GUI sul Raspberry Pi come servizio systemd, con HTTPS.
# Uso: sudo ./deploy/install.sh
# Porte personalizzate: sudo HTTPS_PORT=9443 HTTP_REDIRECT_PORT=8080 ./deploy/install.sh

set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SERVICE="rasp-gui"
HTTPS_PORT="${HTTPS_PORT:-8443}"
HTTP_REDIRECT_PORT="${HTTP_REDIRECT_PORT:-8080}"
PYTHON="${PYTHON:-python3}"
TLS_DIR="/etc/rasp-gui/tls"
DATA_DIR="/var/lib/rasp-gui"

if [[ $EUID -ne 0 ]]; then
  echo "Esegui con sudo: sudo $0" >&2
  exit 1
fi

if ! command -v "$PYTHON" >/dev/null 2>&1; then
  echo "python3 non trovato. Installa con: sudo apt install -y python3" >&2
  exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "openssl non trovato. Installa con: sudo apt install -y openssl" >&2
  exit 1
fi

if [[ ! -x "$APP_DIR/.venv/bin/python" ]]; then
  echo "==> Creo il virtualenv in $APP_DIR/.venv"
  if ! "$PYTHON" -m venv "$APP_DIR/.venv" 2>/dev/null; then
    echo "    python3-venv non disponibile: creo il virtualenv senza pip"
    rm -rf "$APP_DIR/.venv"
    "$PYTHON" -m venv --without-pip "$APP_DIR/.venv"
  fi
fi

if ! "$APP_DIR/.venv/bin/pip" --version >/dev/null 2>&1; then
  echo "==> Installo pip nel virtualenv"
  PYVER="$("$APP_DIR/.venv/bin/python" -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
  TMP_PIP="$(mktemp)"
  if ! curl -fsSL "https://bootstrap.pypa.io/pip/${PYVER}/get-pip.py" -o "$TMP_PIP"; then
    curl -fsSL "https://bootstrap.pypa.io/get-pip.py" -o "$TMP_PIP"
  fi
  "$APP_DIR/.venv/bin/python" "$TMP_PIP"
  rm -f "$TMP_PIP"
fi

echo "==> Installo le dipendenze (potrebbe volerci qualche minuto)"
"$APP_DIR/.venv/bin/pip" install --upgrade pip
"$APP_DIR/.venv/bin/pip" install -r "$APP_DIR/requirements.txt"

echo "==> Preparo le directory dati"
install -d -m 700 "$DATA_DIR"
install -d -m 700 "$TLS_DIR"

echo "==> Certificato HTTPS"
if [[ ! -s "$TLS_DIR/cert.pem" || ! -s "$TLS_DIR/key.pem" ]]; then
  HOST="$(hostname)"
  HOST_LOWER="$(printf '%s' "$HOST" | tr 'A-Z' 'a-z')"
  SAN="DNS:${HOST},DNS:${HOST_LOWER},DNS:${HOST_LOWER}.local,DNS:localhost,IP:127.0.0.1"
  for ip in $(hostname -I 2>/dev/null || true); do
    if [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ && "$SAN" != *"IP:${ip}"* ]]; then
      SAN="${SAN},IP:${ip}"
    fi
  done
  openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 825 \
    -keyout "$TLS_DIR/key.pem" -out "$TLS_DIR/cert.pem" \
    -subj "/CN=${HOST}" \
    -addext "subjectAltName=${SAN}" >/dev/null 2>&1
  chmod 600 "$TLS_DIR/key.pem"
  chmod 644 "$TLS_DIR/cert.pem"
  echo "    Creato certificato self-signed per: ${SAN}"
else
  echo "    Certificato esistente mantenuto ($TLS_DIR/cert.pem)"
fi

echo "==> Configuro il servizio systemd"
cat > "/etc/systemd/system/$SERVICE.service" <<EOF
[Unit]
Description=Rasp GUI - pannello strumenti di rete
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=$APP_DIR
Environment=RASPGUI_HTTPS_PORT=$HTTPS_PORT
Environment=RASPGUI_REDIRECT_PORT=$HTTP_REDIRECT_PORT
ExecStart=$APP_DIR/.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port $HTTPS_PORT --ssl-keyfile $TLS_DIR/key.pem --ssl-certfile $TLS_DIR/cert.pem
Restart=on-failure
RestartSec=3
KillMode=mixed
TimeoutStopSec=25

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "$SERVICE" >/dev/null
systemctl restart "$SERVICE"

sleep 3
if ! systemctl is-active --quiet "$SERVICE"; then
  echo "Il servizio non è partito. Log:" >&2
  journalctl -u "$SERVICE" -n 40 --no-pager >&2
  exit 1
fi

IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
echo
echo "Rasp GUI attiva su https://${IP:-<ip-del-pi>}:$HTTPS_PORT"
echo "http://${IP:-<ip-del-pi>}:$HTTP_REDIRECT_PORT reindirizza a HTTPS"
echo "Al primo accesso ti verrà chiesto di creare nome utente e password."
echo "Log in tempo reale: journalctl -u $SERVICE -f"
