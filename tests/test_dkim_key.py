import base64

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from reconai.scanners.dkim_key import compare


@pytest.mark.parametrize("algorithm", ["rsa", "ed25519"])
def test_public_keys_decode_in_both_parsers(algorithm):
    if algorithm == "rsa":
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
        raw = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    else:
        raw = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    record = "v=DKIM1; k=" + algorithm + "; p=" + base64.b64encode(raw).decode()
    result = compare([record])
    assert result["comparison"] == "Agreement"
    assert result["reconai_decodes"] is result["dkimpy_decodes"] is True


@pytest.mark.parametrize("record", ["p=", "k=rsa; p=YWJjZA==", "k=ed25519; p=YWJjZA=="])
def test_invalid_key_material(record):
    result = compare([record])
    assert result["comparison"] == "Agreement"
    assert result["reconai_decodes"] is result["dkimpy_decodes"] is False


@pytest.mark.parametrize("records", [[], ["p=", "p=YWJj"], ["p=" + "A" * 16384]])
def test_incomplete_evidence(records):
    result = compare(records)
    assert result["comparison"] == "Incomplete coverage"
    expected = "DKIM_NOT_OBSERVED" if not records else "DKIM_AMBIGUOUS" if len(records) > 1 else "UNKNOWN"
    assert result["selector_state"] == expected
