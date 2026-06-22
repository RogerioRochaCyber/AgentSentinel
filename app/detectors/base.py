"""
app/detectors/base.py
Base class for all AgentSentinel detectors.
To add a new detector = inherit BaseDetector and implement _run().
"""
import time
from abc import ABC, abstractmethod
from app.models.detection import DetectionResult


class BaseDetector(ABC):
    """
    Standard interface for detectors.
    Measures latency automatically.
    """
    name: str = "base"

    def analyze(self, text: str) -> DetectionResult:
        start = time.perf_counter()
        result = self._run(text)
        result.latency_ms = (time.perf_counter() - start) * 1000
        result.detector   = self.name
        return result

    @abstractmethod
    def _run(self, text: str) -> DetectionResult:
        """Implement the detection logic here."""
        ...
