"""otpauth://totp/ URIs (Google Authenticator key URI format) -> TOTP entry fields for PUT.
The secret goes only into the PUT request; it is never printed or returned."""
import base64
import struct
from urllib.parse import parse_qs, unquote, urlparse

T_TITLE, T_USER, T_URL = 1, 2, 4
T_TOTP_SECRET, T_TOTP_DIGITS, T_TOTP_PERIOD, T_TOTP_ALGO = 7, 8, 9, 10
ALGOS = {"SHA1": 0, "SHA256": 1, "SHA512": 2}


def parse(uri):
    """-> (title, account, [(tag, bytes)] TOTP fields). Raises ValueError (message without the secret)."""
    u = urlparse((uri or "").strip())
    if u.scheme != "otpauth" or u.netloc.lower() != "totp":
        raise ValueError("not an otpauth://totp/ URI (HOTP is not supported)")
    q = {k.lower(): v[0] for k, v in parse_qs(u.query).items()}
    label = unquote(u.path.lstrip("/"))
    issuer, _, account = label.partition(":") if ":" in label else ("", "", label)
    issuer, account = q.get("issuer", issuer).strip(), account.strip()
    secret = q.get("secret", "").replace(" ", "").upper().rstrip("=")
    try:
        key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    except Exception:
        raise ValueError("secret is not valid base32")
    if not 10 <= len(key) <= 64:
        raise ValueError("secret must be 10..64 bytes")
    digits, period = int(q.get("digits", 6)), int(q.get("period", 30))
    algo = q.get("algorithm", "SHA1").upper()
    if digits not in (6, 7, 8) or not 10 <= period <= 300 or algo not in ALGOS:
        raise ValueError("unsupported digits/period/algorithm")
    title = (issuer or account or "totp")[:64]
    return title, account, [(T_TOTP_SECRET, key), (T_TOTP_DIGITS, bytes([digits])),
                            (T_TOTP_PERIOD, struct.pack("<H", period)), (T_TOTP_ALGO, bytes([ALGOS[algo]]))]
