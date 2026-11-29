import re

import bcrypt

# bcrypt cost factor matching previous Passlib default ($2b$12$...)
BCRYPT_ROUNDS = 12
BCRYPT_MAX_BYTES = 72

# Strict format check for standard OpenBSD bcrypt hashes ($2a$ or $2b$, 2-digit cost 04-31, 53-char base64).
# Prevents malformed/truncated inputs from reaching bcrypt.checkpw (bcrypt 4.0.1 panics on truncated $2b$ hashes).
_BCRYPT_HASH_RE = re.compile(r"^\$2[ab]\$(?:0[4-9]|[12]\d|3[01])\$[./A-Za-z0-9]{53}$")

# Precomputed dummy hash used to neutralize timing side-channel attacks during authentication
DUMMY_HASH = "$2b$12$e86gUvS.qX9E1M7M4G1e6eJqMh1bW1Kz8YQhK0l9E4.gJzN6m9zKe"


def hash_password(password: str) -> str:
    """Hash a password with bcrypt ($2b$12$), rejecting inputs over 72 UTF-8 bytes."""
    password_bytes = password.encode("utf-8")
    if len(password_bytes) > BCRYPT_MAX_BYTES:
        raise ValueError("Password must not exceed 72 bytes when UTF-8 encoded")
    salt = bcrypt.gensalt(rounds=BCRYPT_ROUNDS)
    return bcrypt.hashpw(password_bytes, salt).decode("ascii")


def verify_password(
    plain_password: str,
    hashed_password: str
) -> bool:
    """Verify a password against a stored $2a$/$2b$ bcrypt hash safely.

    Does not reject plain_password > 72 UTF-8 bytes so legacy accounts created
    under silent-truncation behavior remain able to authenticate.
    Returns False for malformed, empty, or unsupported hash strings.
    """
    if not isinstance(plain_password, str) or not isinstance(hashed_password, str):
        return False
    if not _BCRYPT_HASH_RE.match(hashed_password):
        return False
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            hashed_password.encode("ascii"),
        )
    except (ValueError, TypeError):
        return False


def normalize_email(email: str) -> str:
    return email.strip().lower()