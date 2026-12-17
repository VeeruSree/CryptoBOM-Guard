"""
CryptoBOM-Guard
Post-Quantum Cryptography Migration Engine
Developer: Veeranna S
Organization: Infotact Solutions
Version: 0.1.0-alpha
"""

import argparse
import json
from pathlib import Path
from collections import Counter
from datetime import datetime, timezone


PQC_RULES = {
    "MD5": {
        "status": "LEGACY_INSECURE",
        "priority": "CRITICAL",
        "replacement": "SHA-256 / SHA-3",
        "recommendation": (
            "Replace MD5 in security-sensitive hashing."
        )
    },
    "SHA-1": {
        "status": "LEGACY_INSECURE",
        "priority": "CRITICAL",
        "replacement": "SHA-256 / SHA-3",
        "recommendation": (
            "Migrate away from SHA-1 for security-sensitive use."
        )
    },
    "DES": {
        "status": "LEGACY_INSECURE",
        "priority": "CRITICAL",
        "replacement": "AES-256-GCM",
        "recommendation": (
            "Replace DES with authenticated encryption."
        )
    },
    "RSA": {
        "status": "QUANTUM_VULNERABLE",
        "priority": "HIGH",
        "replacement": "ML-KEM / ML-DSA / SLH-DSA",
        "recommendation": (
            "Assess RSA usage. Consider ML-KEM for key "
            "establishment and ML-DSA or SLH-DSA for signatures."
        )
    },
    "ECC": {
        "status": "QUANTUM_VULNERABLE",
        "priority": "HIGH",
        "replacement": "ML-KEM / ML-DSA / SLH-DSA",
        "recommendation": (
            "Plan migration from elliptic-curve key "
            "establishment and signatures to suitable PQC standards."
        )
    },
    "AES": {
        "status": "CONTEXT_REVIEW",
        "priority": "MEDIUM",
        "replacement": "AES-256",
        "recommendation": (
            "Review key length, encryption mode and nonce management."
        )
    },
    "SHA-256": {
        "status": "CONTEXT_REVIEW",
        "priority": "LOW",
        "replacement": "SHA-256 / SHA-384 / SHA-3",
        "recommendation": (
            "Retain where appropriate and review security requirements."
        )
    },
    "ML-KEM": {
        "status": "PQC_STANDARD",
        "priority": "LOW",
        "replacement": "ML-KEM",
        "recommendation": (
            "Verify implementation and parameter selection "
            "against NIST FIPS 203."
        )
    },
    "ML-DSA": {
        "status": "PQC_STANDARD",
        "priority": "LOW",
        "replacement": "ML-DSA",
        "recommendation": (
            "Verify implementation against NIST FIPS 204."
        )
    },
    "SLH-DSA": {
        "status": "PQC_STANDARD",
        "priority": "LOW",
        "replacement": "SLH-DSA",
        "recommendation": (
            "Verify implementation against NIST FIPS 205."
        )
    }
}


def analyze_pqc(findings):
    results = []

    for finding in findings:
        algorithm = str(
            finding.get("algorithm", "UNKNOWN")
        ).upper()

        rule = PQC_RULES.get(
            algorithm,
            {
                "status": "UNKNOWN",
                "priority": "REVIEW",
                "replacement": "Manual assessment",
                "recommendation": (
                    "Review algorithm and implementation manually."
                )
            }
        )

        result = dict(finding)

        result.update({
            "pqc_status": rule["status"],
            "migration_priority": rule["priority"],
            "suggested_replacement": rule["replacement"],
            "migration_recommendation": rule["recommendation"]
        })

        results.append(result)

    return results


def generate_report(results):
    statuses = Counter(
        item["pqc_status"] for item in results
    )

    priorities = Counter(
        item["migration_priority"] for item in results
    )

    return {
        "project": "CryptoBOM-Guard",
        "module": "PQC Migration Engine",
        "version": "0.1.0-alpha",
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "summary": {
            "total_findings": len(results),
            "quantum_vulnerable": statuses[
                "QUANTUM_VULNERABLE"
            ],
            "legacy_insecure": statuses[
                "LEGACY_INSECURE"
            ],
            "pqc_standard_detected": statuses[
                "PQC_STANDARD"
            ],
            "context_review": statuses[
                "CONTEXT_REVIEW"
            ],
            "unknown": statuses["UNKNOWN"],
            "migration_priorities": dict(priorities)
        },

        "standards": {
            "FIPS 203": "ML-KEM",
            "FIPS 204": "ML-DSA",
            "FIPS 205": "SLH-DSA"
        },

        "findings": results,

        "disclaimer": (
            "Educational heuristic assessment only. "
            "Algorithm detection does not establish "
            "implementation security or PQC compliance."
        )
    }


def main():
    parser = argparse.ArgumentParser(
        description="CryptoBOM-Guard PQC Migration Engine"
    )

    parser.add_argument(
        "--input",
        type=Path,
        default=Path("output/findings.json")
    )

    parser.add_argument(
        "--out",
        type=Path,
        default=Path("output/pqc_report.json")
    )

    args = parser.parse_args()

    try:
        findings = json.loads(
            args.input.read_text(encoding="utf-8")
        )

        if not isinstance(findings, list):
            raise ValueError("Findings must be a JSON list.")

        if not all(
            isinstance(item, dict) for item in findings
        ):
            raise ValueError("Invalid finding format.")

        results = analyze_pqc(findings)
        report = generate_report(results)

        args.out.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        args.out.write_text(
            json.dumps(report, indent=2),
            encoding="utf-8"
        )

    except (OSError, ValueError) as error:
        parser.exit(1, f"Error: {error}\n")

    print("=" * 50)
    print("CryptoBOM-Guard | PQC Migration Engine")
    print("=" * 50)

    for key, value in report["summary"].items():
        print(f"{key}: {value}")

    print("=" * 50)
    print(f"Report generated: {args.out}")


if __name__ == "__main__":
    main()
