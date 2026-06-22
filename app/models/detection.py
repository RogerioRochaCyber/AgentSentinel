"""
app/models/detection.py
Data structures used across the application.
"""
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class DetectionResult:
    """Result from a single detector."""
    detector:    str
    score:       int
    triggers:    List[str] = field(default_factory=list)
    explanation: str = ""
    latency_ms:  float = 0.0


@dataclass
class AnalysisResult:
    """Final result combining all detectors."""
    input_hash:   str
    risk_score:   int
    decision:     str          # ALLOWED | REVIEW | BLOCKED
    triggers:     List[str]
    explanation:  str
    source:       str
    agent_id:     str
    request_id:   str
    detectors:    List[DetectionResult] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "request_id":  self.request_id,
            "input_hash":  self.input_hash,
            "risk_score":  self.risk_score,
            "decision":    self.decision,
            "triggers":    self.triggers,
            "explanation": self.explanation,
            "detectors": [
                {
                    "name":        d.detector,
                    "score":       d.score,
                    "triggers":    d.triggers,
                    "latency_ms":  round(d.latency_ms, 2),
                }
                for d in self.detectors
            ]
        }
