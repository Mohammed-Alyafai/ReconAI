"""Operator logs with configured-secret redaction, including tracebacks."""

import logging
import os
import re

SECRET_NAMES = ("DEEPSEEK_API_KEY", "NVD_API_KEY", "RECON_SESSION_SECRET", "RECON_OIDC_CLIENT_SECRET")


def redact(value):
    text = str(value)
    for name in SECRET_NAMES:
        secret = os.environ.get(name, "")
        if secret:
            text = text.replace(secret, "[REDACTED]")
    text = re.sub(r"(?i)(authorization\s*[:=]\s*bearer\s+)\S+", r"\1[REDACTED]", text)
    return text


class SafeFormatter(logging.Formatter):
    def format(self, record):
        return redact(super().format(record))


def configure_logging():
    handler = logging.StreamHandler()
    handler.setFormatter(SafeFormatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)
