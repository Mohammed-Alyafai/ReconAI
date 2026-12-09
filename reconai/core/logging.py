"""Operator logs with configured-secret redaction, including tracebacks."""

import logging
import os
import re

SECRET_NAMES = ("NVIDIA_API_KEY", "DEEPSEEK_API_KEY", "NVD_API_KEY", "RECON_SESSION_SECRET", "RECON_OIDC_CLIENT_SECRET", "SECRET_KEY", "RECON_SECRET_KEY")


def redact(value):
    text = str(value)
    # Replace longer values first when two configured credentials share a prefix.
    values = {os.environ[name] for name in SECRET_NAMES if os.environ.get(name)}
    for secret in sorted(values, key=len, reverse=True):
        text = text.replace(secret, "[REDACTED]")
    text = re.sub(r"(?i)\bnvapi-[a-z0-9_-]{12,}", "[REDACTED]", text)
    text = re.sub(r"(?i)(authorization\s*[:=]\s*bearer\s+)\S+", r"\1[REDACTED]", text)
    return text


class SafeFormatter(logging.Formatter):
    def format(self, record):
        return redact(super().format(record))


def configure_logging():
    handler = logging.StreamHandler()
    handler.setFormatter(SafeFormatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)
