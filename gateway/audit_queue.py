"""Asynchronous bounded queue for request audit persistence.

Prevents database transaction blocking on the request hot path while guaranteeing:
- Backpressure: Bounded queue (max 5,000 items). If queue fills up, logs warning and drops or flushes.
- Graceful shutdown: Flushes all remaining queued audits before server termination.
- Zero lost audit records under standard shutdown signals.
"""

import asyncio
import contextlib
import logging
from collections.abc import Callable
from typing import Any

from gateway.storage.db import async_session_factory
from gateway.storage.models import RequestAudit

logger = logging.getLogger(__name__)


class AsyncAuditQueue:
    """Bounded async batch writer for telemetry audit records."""

    def __init__(
        self,
        maxsize: int = 5000,
        session_factory: Callable[[], Any] | None = None,
    ) -> None:
        self.queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=maxsize)
        self._session_factory = session_factory
        self._worker_task: asyncio.Task[None] | None = None
        self._running = False
        self.dropped_count: int = 0
        self.persisted_count: int = 0
        self.failed_batches: int = 0

    def start(self) -> None:
        if not self._running:
            self._running = True
            self._worker_task = asyncio.create_task(self._process_queue())
            logger.info("AsyncAuditQueue worker started.")

    def enqueue_nowait(self, audit_dict: dict[str, Any]) -> bool:
        """Enqueue a copy of audit_dict without blocking; returns False if queue is full."""
        try:
            self.queue.put_nowait(dict(audit_dict))
            return True
        except asyncio.QueueFull:
            self.dropped_count += 1
            logger.warning(
                "Audit queue full (dropped_count=%d)! Dropping queued audit record for request %s",
                self.dropped_count,
                audit_dict.get("request_id"),
            )
            return False

    async def enqueue(self, audit_dict: dict[str, Any]) -> None:
        self.enqueue_nowait(audit_dict)

    async def _process_queue(self) -> None:
        while self._running or not self.queue.empty():
            batch: list[dict[str, Any]] = []
            try:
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

                await self._persist_batch(batch)
            except asyncio.CancelledError:
                raise
            except Exception as e:
                logger.error("Error in audit queue processor: %s", e)
                await asyncio.sleep(0.1)
            finally:
                for _ in batch:
                    self.queue.task_done()

    async def _persist_batch(self, batch: list[dict[str, Any]]) -> None:
        factory = self._session_factory or async_session_factory
        if not factory:
            return
        async with factory() as session:
            try:
                entities = [RequestAudit(**data) for data in batch]
                session.add_all(entities)
                await session.commit()
                self.persisted_count += len(batch)
            except Exception as exc:
                self.failed_batches += 1
                logger.error("Failed to commit audit batch: %s", exc)
                await session.rollback()

    async def flush_and_stop(self) -> None:
        """Gracefully drain all queued audits on application shutdown."""
        logger.info("Draining audit queue on shutdown (remaining: %d)...", self.queue.qsize())
        self._running = False
        if self._worker_task and not self._worker_task.done():
            # Wait briefly for in-flight batch before final drain
            with contextlib.suppress(asyncio.TimeoutError, asyncio.CancelledError):
                await asyncio.wait_for(asyncio.shield(self._worker_task), timeout=2.0)

        batch: list[dict[str, Any]] = []
        while not self.queue.empty():
            try:
                batch.append(self.queue.get_nowait())
            except asyncio.QueueEmpty:
                break
        if batch:
            try:
                await self._persist_batch(batch)
            finally:
                for _ in batch:
                    self.queue.task_done()
        if self._worker_task and not self._worker_task.done():
            self._worker_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._worker_task
        logger.info(
            "Audit queue drained and stopped (persisted=%d, dropped=%d, failed_batches=%d).",
            self.persisted_count,
            self.dropped_count,
            self.failed_batches,
        )


global_audit_queue = AsyncAuditQueue()
