"""
AgentSentinel - central configuration
All values come from environment variables (.env)
"""
import os
from dotenv import load_dotenv

load_dotenv()

# API
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")
PORT              = int(os.getenv("PORT", 5001))
FLASK_ENV         = os.getenv("FLASK_ENV", "production")

# PostgreSQL
DATABASE_URL      = os.getenv("DATABASE_URL", "")

# Risk thresholds
RISK_BLOCK        = int(os.getenv("RISK_BLOCK",  "75"))
RISK_REVIEW       = int(os.getenv("RISK_REVIEW", "50"))

# Rate limiting
RATE_LIMIT_DEFAULT = os.getenv("RATE_LIMIT", "60 per minute")

# LLM - only triggers if regex_score >= this value
LLM_TRIGGER_SCORE = int(os.getenv("LLM_TRIGGER_SCORE", "20"))

# Product version
VERSION = "0.2.0"
