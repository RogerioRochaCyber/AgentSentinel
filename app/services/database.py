"""
app/services/database.py
PostgreSQL connection management and audit trail.
Schema includes: request_id, trace_id, latency, severity, responsible detector.
"""
import json
import logging
from contextlib import contextmanager
from config.settings import DATABASE_URL

logger = logging.getLogger("agentsentinel.db")

try:
    import psycopg2
    from psycopg2.extras import RealDictCursor
    PG_AVAILABLE = True
except ImportError:
    PG_AVAILABLE = False
    logger.warning("psycopg2 not found - audit trail disabled.")


@contextmanager
def get_conn():
    """Context manager for PostgreSQL connection with auto-close."""
    if not PG_AVAILABLE or not DATABASE_URL:
        yield None
        return
    conn = psycopg2.connect(DATABASE_URL, cursor_factory=RealDictCursor)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    """Creates the required tables if they do not exist."""
    with get_conn() as conn:
        if not conn:
            logger.warning("Database not configured - skipping init_db.")
            return
        with conn.cursor() as cur:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS audit_log (
                    id            SERIAL PRIMARY KEY,
                    timestamp     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    request_id    TEXT NOT NULL,
                    input_hash    TEXT NOT NULL,
                    risk_score    INTEGER NOT NULL,
                    severity      TEXT NOT NULL,         -- LOW | MEDIUM | HIGH | CRITICAL
                    decision      TEXT NOT NULL,         -- ALLOWED | REVIEW | BLOCKED
                    triggers      JSONB,
                    source        TEXT,
                    agent_id      TEXT,
                    raw_preview   TEXT,
                    detectors     JSONB,                 -- per-detector result
                    latency_ms    NUMERIC(8,2),          -- total analysis latency
                    api_key_hash  TEXT                   -- hash of the API key used
                )
            """)
            cur.execute("""
                CREATE INDEX IF NOT EXISTS idx_audit_timestamp
                ON audit_log (timestamp DESC)
            """)
            cur.execute("""
                CREATE INDEX IF NOT EXISTS idx_audit_decision
                ON audit_log (decision)
            """)
            cur.execute("""
                CREATE INDEX IF NOT EXISTS idx_audit_request_id
                ON audit_log (request_id)
            """)

            # API Keys table (basic multi-tenant)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS api_keys (
                    id          SERIAL PRIMARY KEY,
                    key_hash    TEXT UNIQUE NOT NULL,
                    client_name TEXT NOT NULL,
                    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    last_used   TIMESTAMPTZ,
                    is_active   BOOLEAN NOT NULL DEFAULT TRUE,
                    rate_limit  TEXT DEFAULT '60 per minute'
                )
            """)

    logger.info("Database initialized.")


def log_event(
    request_id:  str,
    input_hash:  str,
    risk_score:  int,
    decision:    str,
    triggers:    list,
    source:      str      = "unknown",
    agent_id:    str      = "default",
    raw_preview: str      = "",
    detectors:   list     = None,
    latency_ms:  float    = 0.0,
    api_key_hash: str     = ""
):
    # Map score to severity
    if risk_score >= 75:
        severity = "CRITICAL"
    elif risk_score >= 50:
        severity = "HIGH"
    elif risk_score >= 20:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    with get_conn() as conn:
        if not conn:
            return
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO audit_log
                    (request_id, input_hash, risk_score, severity, decision,
                     triggers, source, agent_id, raw_preview, detectors,
                     latency_ms, api_key_hash)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            """, (
                request_id,
                input_hash,
                risk_score,
                severity,
                decision,
                json.dumps(triggers),
                source,
                agent_id,
                raw_preview,
                json.dumps(detectors or []),
                round(latency_ms, 2),
                api_key_hash
            ))


def get_audit_log(limit: int = 50, decision: str = None) -> list:
    with get_conn() as conn:
        if not conn:
            return []
        with conn.cursor() as cur:
            if decision:
                cur.execute(
                    "SELECT * FROM audit_log WHERE decision=%s ORDER BY timestamp DESC LIMIT %s",
                    (decision.upper(), limit)
                )
            else:
                cur.execute(
                    "SELECT * FROM audit_log ORDER BY timestamp DESC LIMIT %s",
                    (limit,)
                )
            return [dict(r) for r in cur.fetchall()]


def get_stats() -> dict:
    with get_conn() as conn:
        if not conn:
            return {}
        with conn.cursor() as cur:
            cur.execute("""
                SELECT decision, COUNT(*) AS total
                FROM audit_log GROUP BY decision
            """)
            by_decision = {r["decision"]: r["total"] for r in cur.fetchall()}

            cur.execute("""
                SELECT severity, COUNT(*) AS total
                FROM audit_log GROUP BY severity ORDER BY total DESC
            """)
            by_severity = {r["severity"]: r["total"] for r in cur.fetchall()}

            cur.execute("""
                SELECT trigger_item, COUNT(*) AS total
                FROM audit_log,
                     jsonb_array_elements_text(triggers) AS trigger_item
                WHERE triggers IS NOT NULL
                GROUP BY trigger_item
                ORDER BY total DESC LIMIT 10
            """)
            top_triggers = [dict(r) for r in cur.fetchall()]

            cur.execute("""
                SELECT ROUND(AVG(latency_ms),2) AS avg_latency,
                       ROUND(AVG(risk_score),1) AS avg_score
                FROM audit_log
            """)
            row = cur.fetchone()
            averages = dict(row) if row else {}

    return {
        "by_decision":  by_decision,
        "by_severity":  by_severity,
        "top_triggers": top_triggers,
        "averages":     averages
    }
