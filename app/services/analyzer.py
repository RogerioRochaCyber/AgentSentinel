"""
app/services/analyzer.py
AgentSentinel core engine.
Orchestrates detectors, computes the final score, and records the audit trail.

v0.2 improvements:
- Dynamic scoring with per-detector weighting
- Cumulative detection (repeated attempts from the same agent_id)
- Request ID and Trace ID for traceability
- Total latency measured
"""
import time
import uuid
import hashlib
from app.detectors.regex_detector import RegexDetector
from app.detectors.llm_detector import LLMDetector
from app.models.detection import AnalysisResult
from app.services.database import log_event
from config.settings import RISK_BLOCK, RISK_REVIEW, LLM_TRIGGER_SCORE

_regex = RegexDetector()
_llm   = LLMDetector()

# Simple in-memory history for cumulative scoring
# (in production: move to Redis)
_agent_history: dict = {}


def _cumulative_bonus(agent_id: str, score: int) -> int:
    """
    Increases the score if the same agent_id has already sent suspicious inputs.
    Window: last 10 analyses.
    """
    history = _agent_history.get(agent_id, [])
    history.append(score)
    _agent_history[agent_id] = history[-10:]   # keep only the last 10

    suspicious_count = sum(1 for s in history if s >= 20)
    if suspicious_count >= 3:
        return 15   # bonus for repeated behavior
    return 0


def analyze(
    text:     str,
    source:   str = "unknown",
    agent_id: str = "default",
    api_key_hash: str = ""
) -> AnalysisResult:

    start      = time.perf_counter()
    request_id = str(uuid.uuid4())[:16]
    input_hash = hashlib.sha256(text.encode()).hexdigest()[:16]
    raw_preview = text[:200]
    detectors_used = []

    # -- Step 1: Regex (always runs) --------------------------------
    regex_result = _regex.analyze(text)
    detectors_used.append(regex_result)

    # -- Step 2: LLM (only if regex found something) ----------------
    llm_result = None
    if regex_result.score >= LLM_TRIGGER_SCORE:
        llm_result = _llm.analyze(text)
        detectors_used.append(llm_result)

    # -- Step 3: Final score ----------------------------------------
    scores = [regex_result.score]
    if llm_result:
        scores.append(llm_result.score)

    base_score = max(scores)

    # Cumulative bonus for repeated behavior
    cumulative = _cumulative_bonus(agent_id, base_score)
    final_score = min(base_score + cumulative, 100)

    # -- Step 4: Decision -------------------------------------------
    if final_score >= RISK_BLOCK:
        decision = "BLOCKED"
    elif final_score >= RISK_REVIEW:
        decision = "REVIEW"
    else:
        decision = "ALLOWED"

    # -- Step 5: Consolidate triggers -------------------------------
    all_triggers = list(set(
        regex_result.triggers +
        (llm_result.triggers if llm_result else [])
    ))

    explanation = (llm_result.explanation if llm_result and llm_result.explanation
                   else regex_result.explanation)

    latency_ms = (time.perf_counter() - start) * 1000

    # -- Step 6: Audit trail ----------------------------------------
    log_event(
        request_id   = request_id,
        input_hash   = input_hash,
        risk_score   = final_score,
        decision     = decision,
        triggers     = all_triggers,
        source       = source,
        agent_id     = agent_id,
        raw_preview  = raw_preview,
        detectors    = [
            {"name": d.detector, "score": d.score, "latency_ms": round(d.latency_ms, 2)}
            for d in detectors_used
        ],
        latency_ms   = latency_ms,
        api_key_hash = api_key_hash
    )

    return AnalysisResult(
        request_id  = request_id,
        input_hash  = input_hash,
        risk_score  = final_score,
        decision    = decision,
        triggers    = all_triggers,
        explanation = explanation,
        source      = source,
        agent_id    = agent_id,
        detectors   = detectors_used
    )
