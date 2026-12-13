import base64
import json
import re

# header.payload.signature, each part base64url. Headers start with eyJ ('{"')
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")


def b64_json(part):
    part += "=" * (-len(part) % 4)  # base64url drops the padding, put it back
    return json.loads(base64.urlsafe_b64decode(part))


def decode_jwt(token):
    """Returns (header, payload) dicts, or None if it isn't a real JWT.
    The signature is NOT checked, we only read what's inside."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header = b64_json(parts[0])
        payload = b64_json(parts[1])
    except Exception:
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return header, payload


def find_jwts(text):
    return JWT_RE.findall(text or "")
