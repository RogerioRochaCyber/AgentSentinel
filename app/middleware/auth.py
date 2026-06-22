"""
app/middleware/auth.py
API Key authentication - foundation of the multi-tenant model.
Expected header: X-API-Key: <key>
"""
import hashlib
import functools
from flask import request, jsonify
from config.settings import ANTHROPIC_API_KEY


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()[:16]


# Valid API Keys - in production: move to PostgreSQL (api_keys table)
# Format: { key_hash: client_name }
_VALID_KEYS: dict = {}

# Dev mode: if no keys are registered, accept any request
_DEV_MODE = True


def require_api_key(f):
    """Decorator that requires a valid X-API-Key header."""
    @functools.wraps(f)
    def decorated(*args, **kwargs):
        if _DEV_MODE and not _VALID_KEYS:
            return f(*args, **kwargs)

        key = request.headers.get("X-API-Key", "")
        if not key:
            return jsonify({"error": "X-API-Key header required"}), 401

        key_hash = hash_key(key)
        if key_hash not in _VALID_KEYS:
            return jsonify({"error": "Invalid API key"}), 403

        return f(*args, **kwargs)
    return decorated


def get_api_key_hash() -> str:
    """Returns the hash of the API Key present in the request."""
    key = request.headers.get("X-API-Key", "")
    return hash_key(key) if key else ""


def register_key(raw_key: str, client_name: str):
    """Registers a new API key (for use via CLI or admin route)."""
    _VALID_KEYS[hash_key(raw_key)] = client_name
