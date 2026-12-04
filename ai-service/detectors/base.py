from abc import ABC, abstractmethod
from typing import Iterable


class DetectionSignal(dict):
    pass


class Detector(ABC):
    name: str
    version: str

    @abstractmethod
    def supports(self, event_type: str) -> bool:
        """Return whether this detector accepts an event type."""

    @abstractmethod
    def process(self, event: dict) -> list[DetectionSignal]:
        """Produce one or more evidence signals from an event."""

    def health(self) -> dict:
        return {"name": self.name, "version": self.version, "healthy": True}
