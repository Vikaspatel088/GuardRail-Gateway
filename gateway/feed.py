"""In-memory broadcast fan-out for SSE telemetry feed.

Features:
- Bounded queue per subscriber (max buffer 100)
- Drop-oldest backpressure so slow clients do not consume unbounded gateway memory
- Maximum subscriber cap (default 25)
- Periodic heartbeat comment pings
- Zero raw prompt bodies (metadata and stats only)
"""

import asyncio
import contextlib
import json
import logging
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime

logger = logging.getLogger(__name__)


@dataclass
class TelemetryEvent:
    """Safe telemetry event payload broadcast over /admin/feed."""

    event_id: str
    request_id: str
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    key_prefix: str = "unknown"
    model: str = "unknown"
    decision: str = "allow"
    status_code: int = 200
    pii_detected: bool = False
    pii_types: list[str] = field(default_factory=list)
    injection_detected: bool = False
    injection_confidence: float | None = None
    injection_reason: str | None = None
    latency_ms: float = 0.0
    overhead_ms: float = 0.0
    tokens_prompt: int = 0
    tokens_completion: int = 0
    estimated_cost_usd: float = 0.0

    def to_sse(self) -> str:
        """Format as SSE event block."""
        return f"event: telemetry\ndata: {json.dumps(asdict(self))}\n\n"


class FeedBroadcaster:
    """Manages active SSE subscriber queues with drop-oldest backpressure."""

    def __init__(self, max_subscribers: int = 25, buffer_size: int = 100) -> None:
        self.max_subscribers = max_subscribers
        self.buffer_size = buffer_size
        self._subscribers: set[asyncio.Queue[str]] = set()
        self._lock = asyncio.Lock()

    async def register_subscriber(self) -> asyncio.Queue[str]:
        """Register a new subscriber queue."""
        async with self._lock:
            if len(self._subscribers) >= self.max_subscribers:
                raise RuntimeError("Maximum admin feed subscriber limit reached (25).")
            q: asyncio.Queue[str] = asyncio.Queue(maxsize=self.buffer_size)
            self._subscribers.add(q)
            logger.info("Admin feed subscriber connected (total=%d)", len(self._subscribers))
            return q

    async def remove_subscriber(self, queue: asyncio.Queue[str]) -> None:
        """Unregister a subscriber queue on disconnect."""
        async with self._lock:
            self._subscribers.discard(queue)
            logger.info("Admin feed subscriber removed (total=%d)", len(self._subscribers))

    async def broadcast(self, event: TelemetryEvent) -> None:
        """Broadcast an event to all connected subscriber queues with drop-oldest policy."""
        message = event.to_sse()
        async with self._lock:
            subscribers_snapshot = list(self._subscribers)

        for queue in subscribers_snapshot:
            try:
                queue.put_nowait(message)
            except asyncio.QueueFull:
                # Drop oldest event to avoid memory growth on slow consumers
                with contextlib.suppress(asyncio.QueueEmpty):
                    queue.get_nowait()
                with contextlib.suppress(asyncio.QueueFull):
                    queue.put_nowait(message)


# Global singleton broadcaster
global_feed_broadcaster = FeedBroadcaster(max_subscribers=25, buffer_size=100)
