from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional

PBKDF2_ITERATIONS = 600_000
SESSION_TTL = 7 * 24 * 3600
COOKIE_NAME = "raspgui_session"


def _data_dir() -> Path:
    env = os.environ.get("RASPGUI_DATA_DIR")
    if env:
        return Path(env)
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return Path("/var/lib/rasp-gui")
    return Path.home() / ".local" / "state" / "rasp-gui"


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _write_private(path: Path, content: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write(content)
    os.replace(str(tmp), str(path))
    try:
        os.chmod(str(path), 0o600)
    except OSError:
        pass


class AuthStore:
    """Credenziali e sessioni salvate sul dispositivo, mai nel codice."""

    def __init__(self, directory: Optional[Path] = None) -> None:
        self.directory = Path(directory) if directory else _data_dir()
        self.auth_path = self.directory / "auth.json"
        self.secret_path = self.directory / "secret"
        self._lock = threading.Lock()
        self._secret: Optional[bytes] = None

    def _ensure_dir(self) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(str(self.directory), 0o700)
        except OSError:
            pass

    def _secret_bytes(self) -> bytes:
        if self._secret is not None:
            return self._secret
        with self._lock:
            if self._secret is not None:
                return self._secret
            self._ensure_dir()
            try:
                existing = self.secret_path.read_text().strip()
            except FileNotFoundError:
                existing = ""
            if not existing:
                existing = secrets.token_hex(32)
                _write_private(self.secret_path, existing)
            self._secret = bytes.fromhex(existing)
            return self._secret

    def credentials(self) -> Optional[Dict[str, object]]:
        try:
            data = json.loads(self.auth_path.read_text())
        except (FileNotFoundError, ValueError, OSError):
            return None
        if not isinstance(data, dict):
            return None
        if not data.get("username") or not data.get("hash") or not data.get("salt"):
            return None
        return data

    def is_configured(self) -> bool:
        return self.credentials() is not None

    def setup(self, username: str, password: str) -> None:
        username = username.strip()
        if not username:
            raise ValueError("Il nome utente è obbligatorio.")
        if len(username) > 64:
            raise ValueError("Il nome utente è troppo lungo (massimo 64 caratteri).")
        if len(password) < 8:
            raise ValueError("La password deve avere almeno 8 caratteri.")
        if len(password) > 256:
            raise ValueError("La password è troppo lunga (massimo 256 caratteri).")

        with self._lock:
            if self.credentials() is not None:
                raise RuntimeError("Accesso già configurato.")
            self._ensure_dir()
            salt = secrets.token_bytes(16)
            digest = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
            )
            record = {
                "version": 1,
                "username": username,
                "salt": salt.hex(),
                "hash": digest.hex(),
                "iterations": PBKDF2_ITERATIONS,
                "created_at": int(time.time()),
            }
            _write_private(self.auth_path, json.dumps(record))

    def verify(self, username: str, password: str) -> bool:
        creds = self.credentials()
        if creds is None:
            return False
        try:
            salt = bytes.fromhex(str(creds["salt"]))
            expected = bytes.fromhex(str(creds["hash"]))
            iterations = int(creds.get("iterations", PBKDF2_ITERATIONS))
        except (ValueError, TypeError):
            return False
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        username_ok = hmac.compare_digest(str(creds["username"]), username.strip())
        password_ok = hmac.compare_digest(digest, expected)
        return username_ok and password_ok

    def _fingerprint(self, creds: Dict[str, object]) -> str:
        raw = f"{creds.get('username')}:{creds.get('salt')}:{creds.get('hash')}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def create_token(self, username: str) -> str:
        creds = self.credentials()
        if creds is None:
            raise RuntimeError("Account non configurato.")
        now = int(time.time())
        payload = {
            "u": creds["username"],
            "iat": now,
            "exp": now + SESSION_TTL,
            "v": self._fingerprint(creds),
        }
        encoded = _b64e(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        signature = hmac.new(
            self._secret_bytes(), encoded.encode("ascii"), hashlib.sha256
        ).digest()
        return f"{encoded}.{_b64e(signature)}"

    def verify_token(self, token: Optional[str]) -> Optional[str]:
        if not token or "." not in token:
            return None
        encoded, _, signature_text = token.partition(".")
        try:
            signature = _b64d(signature_text)
            expected = hmac.new(
                self._secret_bytes(), encoded.encode("ascii"), hashlib.sha256
            ).digest()
            if not hmac.compare_digest(signature, expected):
                return None
            payload = json.loads(_b64d(encoded).decode("utf-8"))
        except (ValueError, UnicodeDecodeError, TypeError):
            return None
        if not isinstance(payload, dict):
            return None
        creds = self.credentials()
        if creds is None:
            return None
        try:
            if int(payload.get("exp", 0)) < int(time.time()):
                return None
        except (TypeError, ValueError):
            return None
        if not hmac.compare_digest(str(payload.get("v", "")), self._fingerprint(creds)):
            return None
        if not hmac.compare_digest(str(payload.get("u", "")), str(creds["username"])):
            return None
        return str(creds["username"])


class LoginThrottle:
    """Limita i tentativi di login falliti per indirizzo IP."""

    def __init__(self, max_attempts: int = 5, window: int = 300) -> None:
        self.max_attempts = max_attempts
        self.window = window
        self._failures: Dict[str, List[float]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str, now: float) -> List[float]:
        attempts = [t for t in self._failures.get(key, []) if now - t < self.window]
        self._failures[key] = attempts
        return attempts

    def allow(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            return len(self._recent(key, now)) < self.max_attempts

    def fail(self, key: str) -> None:
        now = time.time()
        with self._lock:
            attempts = self._recent(key, now)
            attempts.append(now)
            self._failures[key] = attempts

    def clear(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)
