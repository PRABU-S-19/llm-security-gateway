"""Audit log (Day 10): exactly one event per chat request, for the dashboard and a SIEM.

Each event goes to a JSON-lines file (Wazuh, Splunk or Elastic can tail it) and, when
DATABASE_URL is set, to Postgres table audit.events, where the gateway's database user may only
INSERT (see sql/001_audit.sql). Raw prompts are never stored: only a SHA-256 of the newest user
message and its first 200 characters with personal data masked.

Writing happens in a background task fed by a bounded queue, so a slow or unavailable database
never delays or fails a chat request (fail-open). If the queue fills up, events are dropped and
counted; `dropped` shows how many.
"""

import asyncio
import hashlib
import json
import logging
from datetime import UTC, datetime
from pathlib import Path

log = logging.getLogger("gateway")

COLUMNS = ("id", "ts", "policy_id", "policy_version", "user_id", "role", "status", "decision", "blocked_at", "stream", "latency_ms",
           "model", "codes", "owasp", "classifier_score", "findings", "risk", "documents", "masked",
           "prompt_sha256", "excerpt")
JSONB = {"findings", "risk", "documents", "masked"}


def insert_sql(columns: tuple[str, ...] = COLUMNS) -> str:
    # No ON CONFLICT or RETURNING: both need SELECT, which the gateway's role must not have.
    marks = ", ".join(f"${i}" + ("::jsonb" if c in JSONB else "") for i, c in enumerate(columns, 1))
    return f"INSERT INTO audit.events ({', '.join(columns)}) VALUES ({marks})"


INSERT = insert_sql()
ADMIN_INSERT = "INSERT INTO audit.admin_actions (actor, action, target, detail) VALUES ($1, $2, $3, $4::jsonb)"


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def now() -> datetime:
    return datetime.now(UTC)


class AuditLog:
    def __init__(self, jsonl_path: str | None = None, dsn: str | None = None, maxsize: int = 10_000):
        self.path = Path(jsonl_path).expanduser() if jsonl_path else None
        self.dsn = dsn or None
        self.queue: asyncio.Queue = asyncio.Queue(maxsize)
        self.pool = None
        self.columns = COLUMNS  # narrowed at start to the columns the table has
        self.dropped = 0
        self.db_errors = 0
        self._task: asyncio.Task | None = None

    async def start(self) -> None:
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.dsn:
            try:
                import asyncpg
                self.pool = await asyncpg.create_pool(self.dsn, min_size=1, max_size=2, timeout=5)
                # A column added by a newer migration (sql/) may not exist yet: write the ones that do,
                # rather than failing every insert. information_schema lists columns we may insert into.
                have = {r["column_name"] for r in await self.pool.fetch(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_schema = 'audit' AND table_name = 'events'")}
                if have:
                    self.columns = tuple(c for c in COLUMNS if c in have)
                    missing = [c for c in COLUMNS if c not in have]
                    if missing:
                        log.warning("audit table lacks %s: run scripts/db_setup.sh", ", ".join(missing))
            except Exception as e:  # noqa: BLE001 - any failure: the gateway runs on, file only
                log.warning("audit database unavailable, writing the file only: %s", e)
        self._task = asyncio.create_task(self._writer())

    def emit(self, event: dict) -> None:
        try:
            self.queue.put_nowait(("event", event))
        except asyncio.QueueFull:
            self.dropped += 1
            if self.dropped in (1, 100) or self.dropped % 1000 == 0:
                log.warning("audit queue full: %d events dropped", self.dropped)

    def admin_action(self, actor: str, action: str, target: str | None, detail: dict | None = None) -> None:
        try:
            self.queue.put_nowait(("admin", {"ts": now().isoformat(), "actor": actor, "action": action,
                                             "target": target, "detail": detail or {}}))
        except asyncio.QueueFull:
            self.dropped += 1

    async def _writer(self) -> None:
        while True:
            batch = [await self.queue.get()]
            while not self.queue.empty() and len(batch) < 200:
                batch.append(self.queue.get_nowait())
            try:
                await self._write(batch)
            except Exception as e:  # noqa: BLE001 - never let the writer die
                log.warning("audit write failed: %s", e)
            for _ in batch:
                self.queue.task_done()

    async def _write(self, batch: list) -> None:
        if self.path:
            with self.path.open("a", encoding="utf-8") as f:
                for kind, ev in batch:
                    f.write(json.dumps({"type": kind, **ev}, default=str, ensure_ascii=False) + "\n")
        if not self.pool:
            return
        events = [ev for kind, ev in batch if kind == "event"]
        admins = [ev for kind, ev in batch if kind == "admin"]
        try:
            async with self.pool.acquire() as con:
                if events:
                    await con.executemany(insert_sql(self.columns), [_row(ev, self.columns) for ev in events])
                if admins:
                    await con.executemany(ADMIN_INSERT, [(a["actor"], a["action"], a["target"],
                                                          json.dumps(a["detail"])) for a in admins])
        except Exception as e:  # noqa: BLE001 - a database problem must not stop the file log
            self.db_errors += 1
            if self.db_errors in (1, 10) or self.db_errors % 100 == 0:
                log.warning("audit database write failed (%d so far): %s", self.db_errors, e)

    async def close(self) -> None:
        if self._task:
            try:
                await asyncio.wait_for(self.queue.join(), timeout=5)
            except TimeoutError:
                log.warning("audit: %d events not written at shutdown", self.queue.qsize())
            self._task.cancel()
        if self.pool:
            await self.pool.close()


def _row(ev: dict, columns: tuple[str, ...] = COLUMNS) -> tuple:
    import uuid
    vals = []
    for c in columns:
        v = ev.get(c)
        if c == "id":
            v = uuid.UUID(v)
        elif c == "ts":
            v = datetime.fromisoformat(v)
        elif c in JSONB:
            v = json.dumps(v, default=str) if v is not None else None
        vals.append(v)
    return tuple(vals)
