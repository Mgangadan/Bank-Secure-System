import os
from datetime import timedelta

from dotenv import load_dotenv

load_dotenv()


def _integer_environment(name, default):
    try:
        return int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        return default


def _required_secret_key():
    secret_key = os.environ.get("SECRET_KEY")
    if not secret_key:
        raise RuntimeError(
            "SECRET_KEY is required. Set it in the environment or your .env file."
        )
    return secret_key


class Config:
    SECRET_KEY = _required_secret_key()
    DEBUG = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true"
    SESSION_COOKIE_SAMESITE = "Lax"
    PERMANENT_SESSION_LIFETIME = timedelta(days=30)
    WTF_CSRF_TIME_LIMIT = 3600
    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
    DB_HOST = os.environ.get("DB_HOST", "127.0.0.1")
    DB_PORT = _integer_environment("DB_PORT", 3306)
    DB_USER = os.environ.get("DB_USER", "root")
    DB_PASSWORD = os.environ.get("DB_PASSWORD", "")
    DB_NAME = os.environ.get("DB_NAME", "bankguard_db")

    # Backward-compatible names for existing application modules and tests.
    MYSQL_HOST = os.environ.get("MYSQL_HOST", DB_HOST)
    MYSQL_PORT = _integer_environment("MYSQL_PORT", DB_PORT)
    MYSQL_USER = os.environ.get("MYSQL_USER", DB_USER)
    MYSQL_PASSWORD = os.environ.get("MYSQL_PASSWORD", DB_PASSWORD)
    MYSQL_DATABASE = os.environ.get("MYSQL_DATABASE", DB_NAME)

    FRAUD_DETECTION_THRESHOLDS = {
        "large_transaction_amount": os.environ.get(
            "FRAUD_LARGE_TRANSACTION_AMOUNT", "500000.00"
        ),
        "small_deduction_maximum": os.environ.get(
            "FRAUD_SMALL_DEDUCTION_MAXIMUM", "10.00"
        ),
        "repeat_withdrawal_window_minutes": _integer_environment(
            "FRAUD_REPEAT_WITHDRAWAL_WINDOW_MINUTES", 10
        ),
        "repeat_withdrawal_count": _integer_environment(
            "FRAUD_REPEAT_WITHDRAWAL_COUNT", 3
        ),
        "repeated_deduction_window_minutes": _integer_environment(
            "FRAUD_REPEATED_DEDUCTION_WINDOW_MINUTES", 5
        ),
        "transaction_frequency_window_minutes": _integer_environment(
            "FRAUD_TRANSACTION_FREQUENCY_WINDOW_MINUTES", 15
        ),
        "transaction_frequency_count": _integer_environment(
            "FRAUD_TRANSACTION_FREQUENCY_COUNT", 8
        ),
        "pattern_minimum_history": _integer_environment(
            "FRAUD_PATTERN_MINIMUM_HISTORY", 5
        ),
        "pattern_standard_deviation_multiplier": os.environ.get(
            "FRAUD_PATTERN_STDDEV_MULTIPLIER", "2.5"
        ),
        "medium_risk_score": _integer_environment(
            "FRAUD_MEDIUM_RISK_SCORE", 30
        ),
        "high_risk_score": _integer_environment(
            "FRAUD_HIGH_RISK_SCORE", 60
        ),
    }
