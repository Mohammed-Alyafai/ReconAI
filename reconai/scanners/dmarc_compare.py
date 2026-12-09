"""Compare published email-policy fields on captured data, without additional DNS queries."""
import asyncio
import json
import os
from pathlib import Path
import sys


def tool_python():
    root = Path(__file__).resolve().parents[2] / ".venv" / "checkdmarc"
    return root / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


async def compare(record, native, *, kind="dmarc"):
    result = {"comparison": "Incomplete coverage", "reconai_policy": native}
    if not record:
        return dict(result, status="No single captured policy record")
    if len(record) > 65535:
        return dict(result, status="Record exceeds size limit")
    try:
        process = await asyncio.create_subprocess_exec(str(tool_python()), "-I", __file__, kind,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    except OSError:
        return dict(result, status="checkdmarc unavailable")
    try:
        output, _ = await asyncio.wait_for(process.communicate(json.dumps(record).encode()), 6)
    except asyncio.TimeoutError:
        return dict(result, status="checkdmarc timed out")
    finally:
        if process.returncode is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            await process.wait()
    if process.returncode:
        return dict(result, status="checkdmarc unavailable")
    try:
        policy = json.loads(output)
    except ValueError:
        return dict(result, status="Unreadable checkdmarc result")
    allowed = ("pass", "fail", "softfail", "neutral", "absent") if kind == "spf" else ("none", "quarantine", "reject")
    if policy not in allowed:
        return dict(result, status="checkdmarc could not determine policy")
    result.update(checkdmarc_policy=policy, status="Completed")
    if native is not None:
        result["comparison"] = "Agreement" if native == policy else "Disagreement"
    return result


def dmarc_policy(record):
    from checkdmarc.dmarc import DMARCError, parse_dmarc_record

    # Only v and p enter the policy parser. Report destinations can trigger DNS.
    parts = record.split(";")
    fields = [part for part in parts if part.partition("=")[0].strip().lower() in ("v", "p")]
    try:
        policy = parse_dmarc_record(";".join(fields), "example.invalid")["tags"]["p"]["value"]
    except DMARCError:
        policy = None
    return policy


def spf_all(record):
    from checkdmarc.spf import ALL_TERM_REGEX, SPFError, parse_spf_record

    for token in record.split()[1:]:
        if ALL_TERM_REGEX.fullmatch(token):
            # Parse only the literal all mechanism. Other terms may trigger DNS.
            try:
                parsed = parse_spf_record("v=spf1 " + token.lower(), "example.invalid")
                return parsed.get("parsed", {}).get("all")
            except SPFError:
                return None
    return "absent"


if __name__ == "__main__":
    record = json.load(sys.stdin)
    print(json.dumps(spf_all(record) if sys.argv[1] == "spf" else dmarc_policy(record)))
