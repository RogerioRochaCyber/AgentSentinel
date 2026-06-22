"""
app/api/routes.py
All AgentSentinel HTTP routes.
"""
import logging
from flask import Blueprint, request, jsonify
from app.services.analyzer import analyze
from app.services.database import get_audit_log, get_stats
from app.middleware.auth import require_api_key, get_api_key_hash
from config.settings import VERSION

logger = logging.getLogger("agentsentinel.api")
bp = Blueprint("api", __name__)


# ─────────────────────────────────────────────
# HEALTH
# ─────────────────────────────────────────────

@bp.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "version": VERSION})


# ─────────────────────────────────────────────
# ANALYZE - main endpoint
# ─────────────────────────────────────────────

@bp.route("/analyze", methods=["POST"])
@require_api_key
def analyze_route():
    """
    POST /analyze
    Headers: X-API-Key (optional in dev mode)
    Body:
    {
        "input":    "text to analyze",
        "source":   "email | api | document | unknown",
        "agent_id": "agent identifier"
    }
    Responses:
        200 - ALLOWED
        202 - REVIEW (suspicious, requires human review)
        403 - BLOCKED (attack detected)
    """
    data = request.get_json(silent=True)

    if not data or "input" not in data:
        return jsonify({"error": "Field 'input' is required"}), 400

    text     = str(data.get("input", "")).strip()
    source   = str(data.get("source",   "unknown"))
    agent_id = str(data.get("agent_id", "default"))

    if not text:
        return jsonify({"error": "Empty input"}), 400
    if len(text) > 50_000:
        return jsonify({"error": "Input too long (max 50k chars)"}), 400

    result = analyze(
        text         = text,
        source       = source,
        agent_id     = agent_id,
        api_key_hash = get_api_key_hash()
    )

    logger.info(
        "[%s] decision=%s score=%d triggers=%s source=%s",
        result.request_id, result.decision, result.risk_score,
        result.triggers, source
    )

    status = 403 if result.decision == "BLOCKED" else \
             202 if result.decision == "REVIEW"   else 200

    return jsonify(result.to_dict()), status


# ─────────────────────────────────────────────
# AUDIT TRAIL
# ─────────────────────────────────────────────

@bp.route("/audit", methods=["GET"])
@require_api_key
def audit_route():
    """
    GET /audit?limit=50&decision=BLOCKED
    Returns the last N audit trail events.
    """
    limit    = min(int(request.args.get("limit", 50)), 500)
    decision = request.args.get("decision", None)
    rows     = get_audit_log(limit=limit, decision=decision)

    return jsonify({
        "total":  len(rows),
        "events": rows
    })


# ─────────────────────────────────────────────
# STATS
# ─────────────────────────────────────────────

@bp.route("/stats", methods=["GET"])
@require_api_key
def stats_route():
    """
    GET /stats
    Returns totals by decision, severity, top triggers and averages.
    """
    return jsonify(get_stats())
