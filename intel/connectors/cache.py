"""Bounded TTL cache for connector evidence.

The cache is deliberately small: it stores validated raw response bodies keyed
by (source id, operation, canonical parameters) together with the retrieval
timestamp and the response version, so a cached hit replays through the same
normalization path as a live answer and carries the same provenance.

Policies come from the source contract's freshness section: ``ttl_seconds``
bounds how long an entry may be served as fresh, ``stale_after_seconds`` how
long it may still be served (explicitly marked stale) before the connector
must re-query. An entry older than ``stale_after_seconds`` is expired: it is
never servable and must be invalidated, never silently relabeled stale.
Entry size and entry count are bounded; a body larger than the
policy cap is never cached; malformed payloads are never cached because
connectors validate before storing. ``freshness_for`` maps an entry to
``fresh``/``stale`` inside that window and to ``None`` once expired — the
``unavailable``, ``not_found`` and ``conflicting`` states are provider-level
outcomes, not cache states.
"""
from __future__ import annotations

import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Callable

from .contract import FreshnessState

DEFAULT_MAX_ENTRIES = 128
DEFAULT_MAX_ENTRY_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class CachePolicy:
    """Per-source cache bounds derived from the contract freshness section."""

    ttl_seconds: int
    stale_after_seconds: int
    max_entry_bytes: int = DEFAULT_MAX_ENTRY_BYTES


@dataclass
class CacheEntry:
    """A validated raw response kept for replay."""

    body: bytes
    content_type: str
    retrieved_at: str
    retrieved_monotonic: float
    response_version: str | None = None


def freshness_for(entry: CacheEntry, policy: CachePolicy,
                  now: float | None = None) -> FreshnessState | None:
    """Classify a cache entry as fresh, stale — or expired (``None``).

    Only ``fresh`` and ``stale`` are servable states and both stay inside the
    configured window: ``fresh`` up to ``ttl_seconds``, ``stale`` from there
    up to ``stale_after_seconds``. Past ``stale_after_seconds`` the entry is
    expired: the caller must treat it as a miss and invalidate it — serving
    it as stale would quietly turn dead evidence into data.
    """
    current = time.monotonic() if now is None else now
    age = current - entry.retrieved_monotonic
    if age <= policy.ttl_seconds:
        return FreshnessState.FRESH
    if age <= policy.stale_after_seconds:
        return FreshnessState.STALE
    return None


class BoundedTTLCache:
    """Size-bounded LRU cache; entries beyond bounds are evicted or refused."""

    def __init__(self, max_entries: int = DEFAULT_MAX_ENTRIES,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._entries: OrderedDict[str, CacheEntry] = OrderedDict()
        self._max_entries = max(1, int(max_entries))
        self._lock = threading.Lock()
        self._clock = clock

    def __len__(self) -> int:
        return len(self._entries)

    def get(self, key: str) -> CacheEntry | None:
        """Return the entry and mark it recently used, or None on a miss."""
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            self._entries.move_to_end(key)
            return entry

    def put(self, key: str, entry: CacheEntry, policy: CachePolicy) -> bool:
        """Store an entry; oversized payloads are refused, never truncated."""
        if len(entry.body) > policy.max_entry_bytes:
            return False
        with self._lock:
            self._entries[key] = entry
            self._entries.move_to_end(key)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)
        return True

    def invalidate(self, key: str) -> bool:
        """Drop one entry; returns whether it existed."""
        with self._lock:
            if key in self._entries:
                del self._entries[key]
                return True
            return False

    def clear(self) -> None:
        """Drop every entry."""
        with self._lock:
            self._entries.clear()

    def snapshot(self) -> dict[str, Any]:
        """Return a copy of the cache state for diagnostics."""
        with self._lock:
            return {key: {"retrieved_at": value.retrieved_at,
                          "bytes": len(value.body),
                          "response_version": value.response_version}
                    for key, value in self._entries.items()}
