"""Passwords, JWT tokens and role checks (RBAC) for the SentinelMesh API.

Roles, lowest to highest:
  tier1_analyst    runs investigations, reads everything, CANNOT approve actions
  tier2_responder  approves or rejects actions for low / medium / high risk incidents
  soc_manager      approves or rejects ANY incident incl. critical, and reads the audit log

Passwords are stored as salted PBKDF2-SHA256 hashes (never in plain text).
The JWT signing secret comes from JWT_SECRET in .env. If it is missing, a development
secret is used and a warning is printed. Never commit a real secret.
"""
import hashlib
import hmac
import os
import secrets
import sys
import time
from pathlib import Path

import jwt
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

SECRET = os.getenv("JWT_SECRET")
if not SECRET:
    SECRET = "dev-only-secret-change-me-0123456789abcdef"
    print("WARNING: JWT_SECRET is not set in .env, using an insecure development secret.",
          file=sys.stderr)
ALGO = "HS256"
TOKEN_MINUTES = 480

ROLE_RANK = {"tier1_analyst": 1, "tier2_responder": 2, "soc_manager": 3}
# Minimum role allowed to approve/reject an incident of each risk level.
APPROVAL_MIN_ROLE = {"low": "tier2_responder", "medium": "tier2_responder",
                     "high": "tier2_responder", "critical": "soc_manager"}


def hash_password(password: str, salt: str | None = None):
    salt = salt or secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 200_000).hex()
    return h, salt


def verify_password(password: str, pw_hash: str, salt: str) -> bool:
    h, _ = hash_password(password, salt)
    return hmac.compare_digest(h, pw_hash)


def make_token(username: str, role: str) -> str:
    return jwt.encode({"sub": username, "role": role,
                       "exp": int(time.time()) + TOKEN_MINUTES * 60}, SECRET, algorithm=ALGO)


def decode_token(token: str) -> dict:
    return jwt.decode(token, SECRET, algorithms=[ALGO])


def has_role(role: str, minimum: str) -> bool:
    return ROLE_RANK.get(role, 0) >= ROLE_RANK[minimum]
