"""Bounded sliding windows for replay detection."""

from __future__ import annotations

from collections import deque


class RateTable:
    def __init__(self, seconds: float, max_sources: int) -> None:
        self.seconds = seconds
        self.max_sources = max_sources
        self.truncated = False
        self._events: dict[str, deque[float]] = {}

    def add(self, timestamp: float, key: str) -> int:
        queue = self._events.get(key)
        if queue is None:
            if len(self._events) >= self.max_sources:
                self.truncated = True
                return 0
            queue = deque()
            self._events[key] = queue
        queue.append(timestamp)
        cutoff = timestamp - self.seconds
        while queue and queue[0] < cutoff:
            queue.popleft()
        return len(queue)


class UniqueWindow:
    def __init__(self, seconds: float, max_sources: int) -> None:
        self.seconds = seconds
        self.max_sources = max_sources
        self.truncated = False
        self._events: dict[str, deque[tuple[float, int]]] = {}

    def add(self, timestamp: float, key: str, value: int) -> int:
        queue = self._events.get(key)
        if queue is None:
            if len(self._events) >= self.max_sources:
                self.truncated = True
                return 0
            queue = deque()
            self._events[key] = queue
        queue.append((timestamp, value))
        cutoff = timestamp - self.seconds
        while queue and queue[0][0] < cutoff:
            queue.popleft()
        return len({item for _, item in queue})
