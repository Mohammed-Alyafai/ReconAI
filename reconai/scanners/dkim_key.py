"""Offline parser comparison for one captured DKIM selector TXT record."""
import base64
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa


def record_tags(record):
    tags = {}
    for field in record.split(";"):
        if not field.strip():
            continue
        key, separator, value = field.strip().partition("=")
        key = key.strip()
        if not separator or not key or key in tags:
            return {}
        tags[key] = value.strip()
    if tags.get("v", "DKIM1") != "DKIM1":
        return {}
    return tags


def reconai_decodes(record):
    tags = record_tags(record)
    try:
        data = base64.b64decode("".join(tags["p"].split()), validate=True)
        if tags.get("k", "rsa") == "rsa":
            return isinstance(serialization.load_der_public_key(data), rsa.RSAPublicKey)
        if tags["k"] == "ed25519":
            ed25519.Ed25519PublicKey.from_public_bytes(data)
            return True
    except (KeyError, ValueError, UnsupportedAlgorithm):
        pass
    return False


def compare(records):
    result = {"comparison": "Incomplete coverage"}
    if len(records) != 1 or len(records[0]) > 16384:
        state = "DKIM_AMBIGUOUS" if len(records) > 1 else "UNKNOWN" if records else "DKIM_NOT_OBSERVED"
        return dict(result, status="One bounded key record required", selector_state=state)
    record = records[0]
    native = reconai_decodes(record)
    result["reconai_decodes"] = native
    result["selector_state"] = ("DKIM_PRESENT" if native else "DKIM_REVOKED"
                                if record_tags(record).get("p") == "" else "DKIM_INVALID")
    try:
        import dkim
    except ImportError:
        return dict(result, status="dkimpy unavailable")
    try:
        public_key, _, _, _ = dkim.evaluate_pk(b"captured-selector", record)
        second = public_key is not None
    except dkim.NaClNotFoundError:
        return dict(result, status="dkimpy unavailable")
    except (dkim.KeyFormatError, ValueError, TypeError):
        second = False
    except Exception:
        # A parser failure on untrusted TXT is not a rejection or a scan failure.
        return dict(result, status="dkimpy could not complete")
    if native != second:
        result["selector_state"] = "UNKNOWN"
    return dict(result, dkimpy_decodes=second, status="Completed",
                comparison="Agreement" if native == second else "Disagreement")
