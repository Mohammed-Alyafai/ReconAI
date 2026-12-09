"""Check the captured peer chain offline with SSLyze's bundled Mozilla trust store."""
import asyncio
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import ssl
import sys


def tool_python():
    root = Path(__file__).resolve().parents[2] / ".venv" / "sslyze"
    return root / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def peer_chain(session, leaf):
    # Python 3.13 exposes DER directly; CPython 3.12 exposes certificate objects.
    getter = getattr(session, "get_unverified_chain", None)
    if getter is None:
        getter = getattr(getattr(session, "_sslobj", None), "get_unverified_chain", None)
    if getter is None:
        return []
    certificates = getter() or []
    if not 1 <= len(certificates) <= 16:
        return []
    chain = [ssl.DER_cert_to_PEM_cert(cert) if isinstance(cert, bytes) else cert.public_bytes()
             for cert in certificates]
    if sum(map(len, chain)) > 256 * 1024 or ssl.PEM_cert_to_DER_cert(chain[0]) != leaf:
        return []
    return chain


def evaluate(host, chain):
    from cryptography import x509
    from importlib.metadata import version
    from sslyze.plugins.certificate_info.trust_stores.trust_store_repository import TrustStoresRepository
    try:
        subject = x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        subject = x509.DNSName(host.encode("idna").decode("ascii"))
    store = TrustStoresRepository.get_default().get_main_store()
    result = store.verify_certificate_chain(chain, subject)
    return {"trusted": result.was_validation_successful, "trust_store": store.name,
            "store_version": store.version, "tool_version": version("sslyze")}


def local_trust(host, chain):
    from cryptography import x509
    from cryptography.x509.verification import PolicyBuilder, Store, VerificationError

    try:
        roots = ssl.create_default_context().get_ca_certs(binary_form=True)
        anchors = []
        incomplete_store = False
        for root in roots:
            try:
                anchors.append(x509.load_der_x509_certificate(root))
            except ValueError:
                incomplete_store = True
        if not anchors:
            return None
        store = Store(anchors)
        certificates = [x509.load_pem_x509_certificate(pem.encode("ascii")) for pem in chain]
        try:
            subject = x509.IPAddress(ipaddress.ip_address(host))
        except ValueError:
            subject = x509.DNSName(host.encode("idna").decode("ascii"))
        verifier = PolicyBuilder().store(store).build_server_verifier(subject)
        verifier.verify(certificates[0], certificates[1:])
        return True
    except VerificationError:
        # A missing anchor might have completed the chain.
        return None if incomplete_store else False
    except (ValueError, OSError):
        return None


async def compare(host, session, leaf, live):
    record = {"comparison": "Incomplete coverage", "basis": "captured_chain",
              "live_trusted": live, "local_ca_trusted": None,
              "leaf_sha256": hashlib.sha256(leaf).hexdigest()}
    try:
        interpreter = tool_python()
        chain = peer_chain(session, leaf)
        if chain:
            record["local_ca_trusted"] = await asyncio.to_thread(local_trust, host, chain)
        if not interpreter.is_file():
            return dict(record, status="SSLyze unavailable")
        if not chain:
            return dict(record, status="Peer chain unavailable")
        process = await asyncio.create_subprocess_exec(str(interpreter), "-I", __file__,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        try:
            output, _ = await asyncio.wait_for(process.communicate(
                json.dumps({"host": host, "chain": chain}).encode()), 6)
        finally:
            if process.returncode is None:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
                await process.wait()
        if process.returncode:
            return dict(record, status="SSLyze check failed")
        result = json.loads(output)
        if not isinstance(result, dict) or type(result.get("trusted")) is not bool:
            return dict(record, status="Invalid SSLyze result")
        record.update(result, status="Completed")
        native = record["local_ca_trusted"]
        if native is not None:
            record["comparison"] = "Agreement" if native == result["trusted"] else "Disagreement"
        return record
    except asyncio.TimeoutError:
        return dict(record, status="SSLyze timed out")
    except (OSError, TypeError, ValueError, AttributeError, NotImplementedError):
        return dict(record, status="SSLyze check unavailable")


if __name__ == "__main__":
    request = json.load(sys.stdin)
    print(json.dumps(evaluate(request["host"], request["chain"])))
