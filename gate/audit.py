"""Audit trail: a JSON-lines file on the gate plus a short Discord message per event."""
from __future__ import annotations

import json
import queue
import threading
import time
import urllib.request
from pathlib import Path


MAX_BYTES = 10 * 1024 * 1024   # then audit.jsonl becomes audit.jsonl.1
KEEP = 5                       # old files kept


class Audit:
    def __init__(self, path: Path, webhook_file: Path | None = None, clock=time.time):
        self.path = Path(path)
        self.clock = clock
        self.webhook_url = None
        if webhook_file and Path(webhook_file).is_file():
            self.webhook_url = Path(webhook_file).read_text().strip() or None
        self._queue: queue.Queue = queue.Queue(maxsize=200)
        self._lock = threading.Lock()
        self.sent: list[str] = []      # messages handed to Discord (tests read this)
        if self.webhook_url:
            threading.Thread(target=self._sender, daemon=True, name="discord").start()

    def event(self, kind: str, message: str | None = None, **fields) -> None:
        record = {"ts": round(self.clock(), 3), "event": kind, **fields}
        line = json.dumps(record, sort_keys=True)
        self._append(line)
        if message:
            self.sent.append(message)
            if self.webhook_url:
                try:
                    self._queue.put_nowait(message)
                except queue.Full:
                    self._write_only("discord_dropped", message=message)

    def _write_only(self, kind: str, **fields) -> None:
        self._append(json.dumps({"ts": round(self.clock(), 3), "event": kind, **fields},
                                sort_keys=True))

    def _append(self, line: str) -> None:
        with self._lock:
            if self.path.exists() and self.path.stat().st_size >= MAX_BYTES:
                for n in range(KEEP - 1, 0, -1):
                    old = self.path.with_name(f"{self.path.name}.{n}")
                    if old.exists():
                        old.replace(self.path.with_name(f"{self.path.name}.{n + 1}"))
                self.path.replace(self.path.with_name(f"{self.path.name}.1"))
            with self.path.open("a") as stream:
                stream.write(line + "\n")

    def _sender(self) -> None:
        while True:
            message = self._queue.get()
            body = json.dumps({"content": message[:1900], "allowed_mentions": {"parse": []}}).encode()
            for attempt in range(3):
                try:
                    req = urllib.request.Request(self.webhook_url, data=body, method="POST",
                                                 headers={"Content-Type": "application/json",
                                                          "User-Agent": "lablink-gate"})
                    with urllib.request.urlopen(req, timeout=10):
                        break
                except Exception as exc:  # noqa: BLE001 - never let Discord break the gate
                    if attempt == 2:
                        self._write_only("discord_error", error=type(exc).__name__)
                    time.sleep(2 ** attempt)
