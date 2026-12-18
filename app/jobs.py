from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
MAX_LINES = 8000


@dataclass
class Job:
    id: str
    tool_id: str
    args: dict
    command: List[str]
    started_at: float
    status: str = "running"  # running | completed | stopped | failed
    exit_code: Optional[int] = None
    ended_at: Optional[float] = None
    stop_requested: bool = False
    lines: List[dict] = field(default_factory=list)
    dropped: int = 0
    proc: Optional[subprocess.Popen] = None

    def append(self, text: str) -> None:
        self.lines.append(
            {"i": self.dropped + len(self.lines), "ts": time.time(), "text": text}
        )
        if len(self.lines) > MAX_LINES:
            excess = len(self.lines) - MAX_LINES
            del self.lines[:excess]
            self.dropped += excess

    def public(self) -> dict:
        return {
            "id": self.id,
            "tool_id": self.tool_id,
            "args": self.args,
            "status": self.status,
            "exit_code": self.exit_code,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "stop_requested": self.stop_requested,
            "line_count": self.dropped + len(self.lines),
        }

    def snapshot(self) -> dict:
        return {
            "dropped": self.dropped,
            "lines": list(self.lines),
            "status": self.status,
            "job": self.public(),
        }


class JobManager:
    def __init__(self) -> None:
        self._jobs: Dict[str, Job] = {}
        self._lock = threading.Lock()

    def get(self, job_id: str) -> Optional[Job]:
        with self._lock:
            return self._jobs.get(job_id)

    def list(self, limit: int = 50) -> List[dict]:
        with self._lock:
            jobs = sorted(
                self._jobs.values(), key=lambda j: j.started_at, reverse=True
            )
            return [job.public() for job in jobs[:limit]]

    def _running_for(self, tool_id: str) -> Optional[Job]:
        for job in self._jobs.values():
            if job.tool_id == tool_id and job.status == "running":
                return job
        return None

    def start(self, tool, values: dict) -> Job:
        with self._lock:
            if tool.single_instance:
                running = self._running_for(tool.id)
                if running:
                    raise RuntimeError(
                        f"«{tool.name}» è già in esecuzione. Fermalo prima di avviarne un altro."
                    )

            command = [str(part) for part in tool.command(values)]
            env = dict(os.environ)
            env["PYTHONUNBUFFERED"] = "1"
            try:
                proc = subprocess.Popen(
                    command,
                    cwd=str(ROOT),
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    bufsize=1,
                    start_new_session=True,
                )
            except OSError as exc:
                raise RuntimeError(f"Impossibile avviare il processo: {exc}") from exc

            job = Job(
                id=uuid.uuid4().hex[:12],
                tool_id=tool.id,
                args=values,
                command=command,
                started_at=time.time(),
                proc=proc,
            )
            self._jobs[job.id] = job

        thread = threading.Thread(
            target=self._reader, args=(job,), daemon=True, name=f"job-{job.id}"
        )
        thread.start()
        return job

    def _reader(self, job: Job) -> None:
        proc = job.proc
        if proc is None or proc.stdout is None:
            return
        try:
            for line in proc.stdout:
                with self._lock:
                    job.append(line.rstrip("\r\n"))
        finally:
            code = proc.wait()
            with self._lock:
                job.exit_code = code
                job.ended_at = time.time()
                if job.stop_requested:
                    job.status = "stopped"
                elif code == 0:
                    job.status = "completed"
                else:
                    job.status = "failed"

    def stop(self, job_id: str) -> bool:
        job = self.get(job_id)
        if job is None or job.status != "running" or job.proc is None:
            return False

        with self._lock:
            if job.stop_requested:
                return True
            job.stop_requested = True

        thread = threading.Thread(
            target=self._terminate, args=(job,), daemon=True, name=f"stop-{job.id}"
        )
        thread.start()
        return True

    def _terminate(self, job: Job) -> None:
        proc = job.proc
        if proc is None:
            return
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGINT)
        except (ProcessLookupError, PermissionError):
            return

        try:
            proc.wait(timeout=8)
            return
        except subprocess.TimeoutExpired:
            pass

        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(os.getpgid(proc.pid), sig)
            except (ProcessLookupError, PermissionError):
                return
            try:
                proc.wait(timeout=5)
                return
            except subprocess.TimeoutExpired:
                continue

    def shutdown(self) -> None:
        """Ferma i job attivi in modo che i tool possano ripristinare lo stato."""
        running = [j for j in self._jobs.values() if j.status == "running"]
        for job in running:
            self.stop(job.id)

        deadline = time.time() + 15
        for job in running:
            if job.proc is None:
                continue
            remaining = max(0.5, deadline - time.time())
            try:
                job.proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                pass
