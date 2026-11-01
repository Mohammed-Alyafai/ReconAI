"""Offline report/PDF review fixtures; never accesses the source assessment database."""

import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pypdf import PdfReader  # noqa: E402
from io import BytesIO  # noqa: E402
from reconai.core import history  # noqa: E402
from reconai.reports.pdf import render  # noqa: E402
from tests.test_reports_phase12 import bundle  # noqa: E402
from tests.test_history_phase11 import scan, service, finding, cve  # noqa: E402


def generate():
    out = ROOT / "output/pdf/phase12"
    out.mkdir(parents=True, exist_ok=True)
    artifacts = ROOT / "test-artifacts/phase12"
    artifacts.mkdir(parents=True, exist_ok=True)
    cases = [
        ("Executive_Complete", "executive", False, False),
        ("Executive_Partial", "executive", True, False),
        ("Technical_Complete", "technical", False, False),
        ("Technical_Partial", "technical", True, False),
        ("Technical_History", "technical", True, True),
    ]
    records = []
    for name, kind, partial, include_history in cases:
        b = bundle(kind, partial)
        if include_history:
            old = scan()
            old["findings"] = [finding(finding_id="F-unobserved")]
            old["risk_version"] = "different-score-version"
            b["history"] = history.compare(old, b["assessment"])
            b["history_note"] = "Explicit synthetic saved baseline included."
        start = time.perf_counter()
        data = render(b)
        elapsed = (time.perf_counter() - start) * 1000
        file = out / f"ReconAI_{name}.pdf"
        file.write_bytes(data)
        reader = PdfReader(BytesIO(data))
        texts = [p.extract_text() for p in reader.pages]
        samples = {"cover": 1, "posture": 2}
        for label, needle in [
            ("paths", "Saved attack paths and graph"),
            ("fixes", "Remediation priorities and modeled improvement"),
            ("history", "Selected assessment comparison"),
            ("evidence", "Technical evidence appendix"),
        ]:
            matches = [
                i + 1 for i, t in enumerate(texts) if needle in " ".join(t.split())
            ]
            if matches:
                samples[label] = matches[0]
        records.append(
            {
                "name": name,
                "file": str(file.resolve()),
                "generation_ms": round(elapsed, 2),
                "bytes": len(data),
                "pages": len(reader.pages),
                "sample_pages": samples,
            }
        )
    performance = []
    for name, count in [("small", 1), ("medium", 15), ("large", 100)]:
        b = bundle("technical")
        b["assessment"]["services"] = [
            service(port=1000 + i, hostname=f"host-{i}.example.test")
            for i in range(count)
        ]
        b["assessment"]["findings"] = [
            finding(
                finding_id=f"F-{i}",
                title=f"Retained finding {i}",
                evidence={"banner": "x" * 800},
            )
            for i in range(count)
        ]
        b["assessment"]["cves"] = [
            cve(cve_id=f"CVE-2026-{1000 + i}") for i in range(count)
        ]
        start = time.perf_counter()
        data = render(b)
        elapsed = (time.perf_counter() - start) * 1000
        file = artifacts / f"performance-{name}.pdf"
        file.write_bytes(data)
        performance.append(
            {
                "size": name,
                "services_findings_cves_each": count,
                "generation_ms": round(elapsed, 2),
                "bytes": len(data),
                "pages": len(PdfReader(BytesIO(data)).pages),
            }
        )
    report = {
        "model": "reports-v1",
        "method": "Single local offline synthetic report generation. No enterprise capacity claim.",
        "samples": records,
        "performance": performance,
    }
    (artifacts / "pdf-review.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    generate()
