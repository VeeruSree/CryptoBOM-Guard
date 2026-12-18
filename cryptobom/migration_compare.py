"""
CryptoBOM-Guard - Migration Comparison Engine
Educational Cybersecurity Project
"""

import json
import subprocess
import sys
from pathlib import Path
from datetime import datetime, timezone

BASE = Path(__file__).resolve().parent
OUTPUT = BASE / "output"


def scan_sample(folder, label):
    target = OUTPUT / label
    target.mkdir(parents=True, exist_ok=True)

    report_file = target / "findings.json"

    if report_file.exists():
        report_file.unlink()

    subprocess.run(
        [
            sys.executable,
            str(BASE / "guard.py"),
            folder,
            "--out",
            str(target)
        ],
        cwd=BASE,
        check=True
    )

    findings = json.loads(
        report_file.read_text(encoding="utf-8")
    )

    return findings


def summarize(findings):
    scores = [float(f["risk"]) for f in findings]

    return {
        "total_findings": len(scores),
        "high_risk": sum(s >= 80 for s in scores),
        "medium_risk": sum(
            40 <= s < 80 for s in scores
        ),
        "low_risk": sum(s < 40 for s in scores),
        "total_risk_score": round(sum(scores), 2),
        "average_risk_score": round(
            sum(scores) / len(scores), 2
        ) if scores else 0
    }


def main():
    before = summarize(
        scan_sample("demo", "migration_before")
    )

    after = summarize(
        scan_sample("clean", "migration_after")
    )

    old_score = before["total_risk_score"]
    new_score = after["total_risk_score"]

    improvement = (
        round(
            (old_score - new_score)
            / old_score * 100,
            2
        )
        if old_score > 0 else None
    )

    report = {
        "project": "CryptoBOM-Guard",
        "module": "Migration Comparison Engine",
        "version": "0.1.0",
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "before_migration": before,
        "after_migration": after,
        "comparison": {
            "risk_score_reduction": round(
                old_score - new_score, 2
            ),
            "risk_reduction_percentage": improvement,
            "high_risk_reduction": (
                before["high_risk"]
                - after["high_risk"]
            )
        },
        "limitations": (
            "Educational comparison of demo and clean "
            "samples using heuristic risk scores. "
            "Not proof of security or PQC compliance."
        )
    }

    report_path = (
        OUTPUT / "migration_comparison.json"
    )

    report_path.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    print("\nCryptoBOM-Guard Migration Comparison")
    print("-" * 45)
    print("Before:", old_score)
    print("After:", new_score)
    print("Risk reduction (%):", improvement)
    print("Report saved:", report_path)


if __name__ == "__main__":
    main()
