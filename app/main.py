from __future__ import annotations

import asyncio
import json
import os
import re
import socket
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from . import __version__
from .auth import COOKIE_NAME, SESSION_TTL, AuthStore, LoginThrottle
from .jobs import JobManager
from .registry import discover

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "static"

tools = discover()
manager = JobManager()
auth = AuthStore()
throttle = LoginThrottle()

# Se impostati, l'app avvia un piccolo listener HTTP che reindirizza su HTTPS.
# Esempio (systemd): RASPGUI_REDIRECT_PORT=8080 RASPGUI_HTTPS_PORT=8443
REDIRECT_PORT = int(os.environ.get("RASPGUI_REDIRECT_PORT", "0") or "0")
HTTPS_PORT = int(os.environ.get("RASPGUI_HTTPS_PORT", "8443") or "8443")

PUBLIC_API = {
    "/api/auth/status",
    "/api/auth/login",
    "/api/auth/setup",
    "/api/auth/logout",
}


async def _serve_redirect(port: int, https_port: int):
    """Listener HTTP minimale: 308 verso l'equivalente HTTPS."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            try:
                data = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
            except Exception:
                return

            first = data.split(b"\r\n", 1)[0].decode("latin1", "replace")
            parts = first.split(" ")
            target = parts[1] if len(parts) >= 2 and parts[1].startswith("/") else "/"

            host = ""
            for line in data.split(b"\r\n")[1:]:
                if line.lower().startswith(b"host:"):
                    host = line.split(b":", 1)[1].strip().decode("latin1", "replace")
                    break

            hostname = host
            if host.startswith("["):
                hostname = host.split("]", 1)[0] + "]"
            elif host.count(":") == 1:
                hostname = host.split(":", 1)[0]
            if not hostname or not re.fullmatch(r"[A-Za-z0-9.\-:\[\]]+", hostname):
                hostname = "localhost"

            location = f"https://{hostname}:{https_port}{target}"
            response = (
                "HTTP/1.1 308 Permanent Redirect\r\n"
                f"Location: {location}\r\n"
                "Content-Length: 0\r\n"
                "Connection: close\r\n\r\n"
            )
            writer.write(response.encode("ascii", "ignore"))
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    return await asyncio.start_server(handle, "0.0.0.0", port)


@asynccontextmanager
async def lifespan(app: FastAPI):
    redirect_server = None
    if REDIRECT_PORT and REDIRECT_PORT != HTTPS_PORT:
        try:
            redirect_server = await _serve_redirect(REDIRECT_PORT, HTTPS_PORT)
            print(
                f"[rasp-gui] redirect HTTP :{REDIRECT_PORT} -> https://...:{HTTPS_PORT}",
                flush=True,
            )
        except OSError as exc:
            print(
                f"[rasp-gui] redirect HTTP :{REDIRECT_PORT} non attivo: {exc}",
                flush=True,
            )
    try:
        yield
    finally:
        if redirect_server is not None:
            redirect_server.close()
            try:
                await redirect_server.wait_closed()
            except Exception:
                pass
        manager.shutdown()


app = FastAPI(title="Rasp GUI", version=__version__, lifespan=lifespan)


def _is_https(request: Request) -> bool:
    return request.url.scheme == "https"


def _session_username(request: Request) -> Optional[str]:
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return None
    return auth.verify_token(token)


@app.middleware("http")
async def security_and_auth(request: Request, call_next):
    path = request.url.path

    # Difesa CSRF: le richieste mutanti same-origin hanno Origin == Host.
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("origin")
        if origin:
            host = request.headers.get("host", "")
            if urlparse(origin).netloc.lower() != host.lower():
                return JSONResponse(
                    {"detail": "Origine della richiesta non valida."}, status_code=403
                )

    if path.startswith("/api/") and path not in PUBLIC_API:
        username = _session_username(request)
        if username is None:
            return JSONResponse(
                {"detail": "Autenticazione richiesta."}, status_code=401
            )
        request.state.username = username

    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    return response


def _set_session(response: JSONResponse, request: Request, username: str) -> None:
    token = auth.create_token(username)
    response.set_cookie(
        key=COOKIE_NAME,
        value=token,
        max_age=SESSION_TTL,
        httponly=True,
        samesite="lax",
        secure=_is_https(request),
        path="/",
    )


@app.get("/api/auth/status")
async def auth_status(request: Request):
    configured = auth.is_configured()
    username = _session_username(request) if configured else None
    return {
        "setup_required": not configured,
        "authenticated": username is not None,
        "username": username,
        "hostname": socket.gethostname(),
        "version": __version__,
    }


@app.post("/api/auth/setup")
async def auth_setup(request: Request, payload: Optional[dict] = None):
    if auth.is_configured():
        raise HTTPException(409, "Accesso già configurato. Esegui il login.")

    data = payload or {}
    raw_username = data.get("username")
    raw_password = data.get("password")
    username = raw_username.strip() if isinstance(raw_username, str) else ""
    password = raw_password if isinstance(raw_password, str) else ""

    try:
        auth.setup(username, password)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(409, str(exc)) from exc

    response = JSONResponse({"ok": True, "username": username})
    _set_session(response, request, username)
    return response


@app.post("/api/auth/login")
async def auth_login(request: Request, payload: Optional[dict] = None):
    if not auth.is_configured():
        raise HTTPException(409, "Accesso non ancora configurato.")

    client = request.client.host if request.client else "unknown"
    if not throttle.allow(client):
        raise HTTPException(
            429, "Troppi tentativi falliti. Riprova tra qualche minuto."
        )

    data = payload or {}
    raw_username = data.get("username")
    raw_password = data.get("password")
    username = raw_username.strip() if isinstance(raw_username, str) else ""
    password = raw_password if isinstance(raw_password, str) else ""

    if not auth.verify(username, password):
        throttle.fail(client)
        raise HTTPException(401, "Nome utente o password non validi.")

    throttle.clear(client)
    response = JSONResponse({"ok": True, "username": username})
    _set_session(response, request, username)
    return response


@app.post("/api/auth/logout")
async def auth_logout():
    response = JSONResponse({"ok": True})
    response.delete_cookie(COOKIE_NAME, path="/")
    return response


@app.get("/api/info")
async def info():
    return {
        "hostname": socket.gethostname(),
        "version": __version__,
    }


@app.get("/api/tools")
async def list_tools():
    return [tool.to_dict() for tool in tools.values()]


@app.get("/api/jobs")
async def list_jobs():
    return manager.list()


@app.get("/api/jobs/{job_id}")
async def get_job(job_id: str):
    job = manager.get(job_id)
    if job is None:
        raise HTTPException(404, "Job non trovato.")
    return job.public()


@app.post("/api/tools/{tool_id}/run")
async def run_tool(tool_id: str, payload: Optional[dict] = None):
    tool = tools.get(tool_id)
    if tool is None:
        raise HTTPException(404, "Strumento non trovato.")

    values, errors = tool.validate(payload or {})
    if errors:
        raise HTTPException(422, errors)

    try:
        job = manager.start(tool, values)
    except RuntimeError as exc:
        raise HTTPException(409, str(exc)) from exc

    return job.public()


@app.post("/api/jobs/{job_id}/stop")
async def stop_job(job_id: str):
    job = manager.get(job_id)
    if job is None:
        raise HTTPException(404, "Job non trovato.")
    if job.status != "running":
        raise HTTPException(409, "Il job non è più in esecuzione.")
    if not manager.stop(job_id):
        raise HTTPException(409, "Impossibile fermare il job.")
    return {"ok": True}


@app.get("/api/jobs/{job_id}/stream")
async def job_stream(job_id: str, from_index: int = Query(0, alias="from")):
    job = manager.get(job_id)
    if job is None:
        raise HTTPException(404, "Job non trovato.")

    async def event_stream():
        index = max(0, from_index)
        while True:
            snapshot = job.snapshot()
            base = snapshot["dropped"]
            lines = snapshot["lines"]
            if index < base:
                index = base

            while index < base + len(lines):
                item = lines[index - base]
                yield f"event: line\ndata: {json.dumps(item)}\n\n"
                index += 1

            if snapshot["status"] != "running":
                yield f"event: end\ndata: {json.dumps(snapshot['job'])}\n\n"
                return

            await asyncio.sleep(0.25)

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


app.mount("/static", StaticFiles(directory=str(STATIC)), name="static")


@app.get("/")
async def index():
    return FileResponse(STATIC / "index.html")
