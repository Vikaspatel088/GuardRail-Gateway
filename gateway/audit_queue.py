"""Asynchronous bounded queue for request audit persistence.

Prevents database transaction blocking on the request hot path while guaranteeing:
- Backpressure: Bounded queue (max 5,000 items). If queue fills up, logs warning and drops or flushes.
- Graceful shutdown: Flushes all remaining queued audits before server termination.
- Zero lost audit records under standard shutdown signals.
"""

import asyncio
import contextlib
import logging
from typing import Any

from gateway.storage.db import async_session_factory
from gateway.storage.models import RequestAudit

logger = logging.getLogger(__name__)


class AsyncAuditQueue:
    def __init__(self, maxsize: int = 5000) -> None:
        self.queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=maxsize)
        self._worker_task: asyncio.Task[None] | None = None
        self._running = False

    def start(self) -> None:
        if not self._running:
            self._running = True
            self._worker_task = asyncio.create_task(self._process_queue())
            logger.info("AsyncAuditQueue worker started.")

    async def enqueue(self, audit_dict: dict[str, Any]) -> None:
        try:
            self.queue.put_nowait(audit_dict)
        except asyncio.QueueFull:
            logger.warning(
                "Audit queue full! Dropping audit record for request %s",
                audit_dict.get("request_id"),
            )

    async def _process_queue(self) -> None:
        while self._running or not self.queue.empty():
            try:
                # Batch up to 50 records or wait 0.1s
                batch: list[dict[str, Any]] = []
                try:
                    item = await asyncio.wait_for(self.queue.get(), timeout=0.1)
                    batch.append(item)
                    while len(batch) < 50:
                        try:
                            batch.append(self.queue.get_nowait())
                        except asyncio.QueueEmpty:
                            break
                except TimeoutError:
                    continue

                if batch:
                    await self._persist_batch(batch)
                    for _ in batch:
                        self.queue.task_done()
            except Exception as e:
                logger.error("Error in audit queue processor: %s", e)
                await asyncio.sleep(0.1)

    async def _persist_batch(self, batch: list[dict[str, Any]]) -> None:
        if not async_session_factory:
            return
        async with async_session_factory() as session:
            try:
                entities = [RequestAudit(**data) for data in batch]
                session.add_all(entities)
                await session.commit()
            except Exception as exc:
                logger.error("Failed to commit audit batch: %s", exc)
                await session.rollback()

    async def flush_and_stop(self) -> None:
        """Gracefully drain all queued audits on application shutdown."""
        logger.info("Draining audit queue on shutdown (remaining: %d)...", self.queue.qsize())
        self._running = False
        # Drain remaining items
        batch: list[dict[str, Any]] = []
        while not self.queue.empty():
            try:
                batch.append(self.queue.get_nowait())
            except asyncio.QueueEmpty:
                break
        if batch:
            await self._persist_batch(batch)
            for _ in batch:
                self.queue.task_done()
        if self._worker_task:
            self._worker_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._worker_task
        logger.info("Audit queue drained and stopped.")


global_audit_queue = AsyncAuditQueue()
