"""
main.py - AgentSentinel entry point
Run: python main.py
"""
import os
from app import create_app
from config.settings import PORT, VERSION, FLASK_ENV, DATABASE_URL, ANTHROPIC_API_KEY

app = create_app()

if __name__ == "__main__":
    print("=" * 52)
    print(f"  AgentSentinel v{VERSION}")
    print("=" * 52)
    print(f"  PostgreSQL : {'OK' if DATABASE_URL else 'NOT CONFIGURED'}")
    print(f"  LLM        : {'OK' if ANTHROPIC_API_KEY else 'NOT CONFIGURED'}")
    print(f"  Port       : {PORT}")
    print(f"  Environment: {FLASK_ENV}")
    print("=" * 52)

    app.run(
        host  = "0.0.0.0",
        port  = PORT,
        debug = FLASK_ENV == "development"
    )
