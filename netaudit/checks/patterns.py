import re

# name: (regex, severity, confidence)
# Specific formats are "likely". The generic "key = '...'" one is only a
# candidate because it matches a lot of harmless config too.
SECRET_PATTERNS = {
    "AWS access key": (r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "high", "likely"),
    "AWS secret key": (r"(?i)aws.{0,20}secret.{0,20}['\"][0-9a-zA-Z/+]{40}['\"]", "high", "likely"),
    "Google API key": (r"\bAIza[0-9A-Za-z_-]{35}\b", "medium", "likely"),
    "Google service account": (r"\"type\":\s*\"service_account\"", "critical", "likely"),
    "Azure SAS token": (r"[?&]sig=[0-9A-Za-z%/+]{30,}", "high", "likely"),
    "Stripe secret key": (r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b", "critical", "likely"),
    "Slack token": (r"\bxox[abprs]-[0-9A-Za-z-]{10,}\b", "high", "likely"),
    "Slack webhook": (r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+", "medium", "likely"),
    "GitHub token": (r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36}\b|\bgithub_pat_[0-9A-Za-z_]{50,}\b", "critical", "likely"),
    "GitLab token": (r"\bglpat-[0-9A-Za-z_-]{20}\b", "critical", "likely"),
    "npm token": (r"\bnpm_[0-9A-Za-z]{36}\b", "high", "likely"),
    "Twilio key": (r"\bSK[0-9a-fA-F]{32}\b", "high", "likely"),
    "SendGrid key": (r"\bSG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}\b", "high", "likely"),
    "Mailgun key": (r"\bkey-[0-9a-zA-Z]{32}\b", "high", "likely"),
    "OpenAI key": (r"\bsk-(?:proj-)?[0-9A-Za-z_-]{32,}\b", "critical", "likely"),
    "Anthropic key": (r"\bsk-ant-[0-9A-Za-z_-]{32,}\b", "critical", "likely"),
    "Shopify token": (r"\bshp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}\b", "high", "likely"),
    "Square token": (r"\bsq0(?:atp|csp)-[0-9A-Za-z_-]{22,}\b", "high", "likely"),
    "Braintree token": (r"access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}", "critical", "likely"),
    "DigitalOcean token": (r"\bdop_v1_[0-9a-f]{64}\b", "critical", "likely"),
    "Private key": (r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY", "critical", "likely"),
    "Password in URL": (r"[a-z][a-z0-9+.-]*://[^/\s:@\"']+:[^/\s:@\"']+@[^\s\"']+", "high", "likely"),
    "Generic secret": (r"(?i)['\"]?(?:api[_-]?key|apikey|secret|client[_-]?secret|password|passwd|access[_-]?token|auth[_-]?token)['\"]?\s*[:=]\s*['\"]([A-Za-z0-9_\-+/=.]{8,})['\"]", "medium", "candidate"),
}

# Personal data that shouldn't show up in responses or storage
PII_PATTERNS = {
    "email": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    "credit card": r"\b(?:\d[ -]?){13,19}\b",
    "US SSN": r"\b\d{3}-\d{2}-\d{4}\b",
    "IBAN": r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b",
}

# A plain piece of text each pattern needs. Looking for it with "in" is much
# faster than running the regex, so the regex only runs when the text could match.
QUICK_WORDS = {
    "AWS access key": ("AKIA", "ASIA"), "AWS secret key": ("aws", "AWS"), "Google API key": ("AIza",),
    "Google service account": ("service_account",), "Azure SAS token": ("sig=",),
    "Stripe secret key": ("_live_",), "Slack token": ("xox",), "Slack webhook": ("hooks.slack.com",),
    "GitHub token": ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"), "GitLab token": ("glpat-",),
    "npm token": ("npm_",), "Twilio key": ("SK",), "SendGrid key": ("SG.",), "Mailgun key": ("key-",),
    "OpenAI key": ("sk-",), "Anthropic key": ("sk-ant-",), "Shopify token": ("shpat_", "shpca_", "shppa_", "shpss_"),
    "Square token": ("sq0",), "Braintree token": ("access_token$production",), "DigitalOcean token": ("dop_v1_",),
    "Private key": ("PRIVATE KEY",), "Password in URL": ("@",),
    "Generic secret": ("key", "Key", "KEY", "secret", "Secret", "SECRET", "pass", "Pass", "PASS", "token", "Token", "TOKEN"),
}

COMPILED_SECRETS = {name: (re.compile(rx), sev, conf) for name, (rx, sev, conf) in SECRET_PATTERNS.items()}
COMPILED_PII = {name: re.compile(rx) for name, rx in PII_PATTERNS.items()}

# Values the generic pattern matches that are obviously not secrets
PLACEHOLDERS = ("xxxx", "****", "your_", "your-", "example", "changeme", "placeholder", "undefined", "null", "<", "{{", "${")


def luhn_ok(number):
    """Real card numbers pass the Luhn checksum; random digit runs mostly don't."""
    digits = [int(d) for d in number if d.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def find_secrets(text):
    """[(pattern name, matched text, severity, confidence), ...]"""
    found = []
    if not text:
        return found
    for name, (rx, severity, confidence) in COMPILED_SECRETS.items():
        quick = QUICK_WORDS.get(name)
        if quick and not any(word in text for word in quick):
            continue
        for m in rx.finditer(text):
            value = m.group(1) if m.groups() else m.group(0)
            if any(p in value.lower() for p in PLACEHOLDERS):
                continue
            # A real generic secret mixes letters and digits; "password" = "confirmPassword" doesn't
            if name == "Generic secret" and not (re.search(r"\d", value) and re.search(r"[A-Za-z]", value)):
                continue
            found.append((name, value, severity, confidence))
    return found


def find_pii(text):
    """[(kind, matched text), ...]"""
    found = []
    if not text:
        return found
    for kind, rx in COMPILED_PII.items():
        for m in rx.finditer(text):
            value = m.group(0)
            if kind == "credit card" and not luhn_ok(value):
                continue
            if kind == "email" and value.lower().endswith((".png", ".jpg", ".svg", ".gif", ".webp")):
                continue  # image@2x.png and similar
            if kind == "email" and value.lower().split("@")[1] in ("example.com", "example.org", "domain.com", "email.com", "sentry.io"):
                continue
            found.append((kind, value))
    return found
