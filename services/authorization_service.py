"""Service boundary for simulated transaction authorization checks."""

from models.authorization_model import verify_customer_transaction_authorization


def verify_transaction_authorization(customer_id, transaction_id):
    """Verify recorded evidence without claiming live-bank verification."""
    return verify_customer_transaction_authorization(customer_id, transaction_id)
