"""
app/__init__.py
Flask application factory with rate limiting and structured logging.
"""
import logging
import sys
from flask import Flask
from app.api.routes import bp
from app.services.database import init_db
from config.settings import FLASK_ENV, RATE_LIMIT_DEFAULT

try:
    from flask_limiter import Limiter
    from flask_limiter.util import get_remote_address
    LIMITER_AVAILABLE = True
except ImportError:
    LIMITER_AVAILABLE = False


def setup_logging():
    logging.basicConfig(
        stream  = sys.stdout,
        level   = logging.INFO,
        format  = "%(asctime)s [%(levelname)s] %(name)s — %(message)s",
        datefmt = "%Y-%m-%dT%H:%M:%S"
    )


def create_app() -> Flask:
    setup_logging()
    logger = logging.getLogger("agentsentinel")

    app = Flask(__name__)

    # Rate limiting
    if LIMITER_AVAILABLE:
        limiter = Limiter(
            get_remote_address,
            app              = app,
            default_limits   = [RATE_LIMIT_DEFAULT],
            storage_uri      = "memory://",   # switch to Redis in production
        )
        logger.info("Rate limiting active: %s", RATE_LIMIT_DEFAULT)
    else:
        logger.warning("flask-limiter not installed - rate limiting disabled.")

    # Register routes
    app.register_blueprint(bp)

    # Initialize database
    with app.app_context():
        init_db()

    logger.info("AgentSentinel ready. Env=%s", FLASK_ENV)
    return app
