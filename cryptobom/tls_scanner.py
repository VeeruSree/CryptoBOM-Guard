
"""
CryptoBOM-Guard - TLS/SSL Security Scanner
Educational Cybersecurity Project
"""

import argparse
import json
import socket
import ssl
from datetime import datetime, timezone
from pathlib import Path


VERSION = "0.1.0"


def scan_tls(host, port=443):
    result = {
        "host": host,
        "port": port,
        "status": "UNKNOWN",
        "tls_version": None,
        "cipher": None,
        "cipher_bits": None,
        "certificate": {},
        "risk_level": "UNKNOWN",
        "recommendations": []
    }

    try:
        context = ssl.create_default_context()

        with socket.create_connection(
            (host, port), timeout=10
        ) as connection:

            with context.wrap_socket(
                connection, server_hostname=host
            ) as secure_socket:

                certificate = secure_socket.getpeercert()
                cipher = secure_socket.cipher()
                protocol = secure_socket.version()

                expiry = datetime.fromtimestamp(
                    ssl.cert_time_to_seconds(
                        certificate["notAfter"]
                    ),
                    tz=timezone.utc
                )

                now = datetime.now(timezone.utc)
                days_remaining = (expiry - now).days

                subject = {
                    key: value
                    for group in certificate.get("subject", [])
                    for key, value in group
                }

                issuer = {
                    key: value
                    for group in certificate.get("issuer", [])
                    for key, value in group
                }

                result.update({
                    "status": "SUCCESS",
                    "tls_version": protocol,
                    "cipher": cipher[0],
                    "cipher_bits": cipher[2],
                    "certificate": {
                        "subject": subject,
                        "issuer": issuer,
                        "valid_from": certificate.get(
                            "notBefore"
                        ),
                        "valid_until": expiry.isoformat(),
                        "days_remaining": days_remaining,
                        "verified": True
                    }
                })

                risk = "LOW"
                recommendations = []

                if protocol not in ("TLSv1.2", "TLSv1.3"):
                    risk = "HIGH"
                    recommendations.append(
                        "Upgrade to TLS 1.2 or TLS 1.3."
                    )

                if days_remaining < 7:
                    risk = "HIGH"
                    recommendations.append(
                        "Renew the certificate immediately."
                    )

                elif days_remaining < 30:
                    if risk != "HIGH":
                        risk = "MEDIUM"

                    recommendations.append(
                        "Renew the certificate within 30 days."
                    )

                if cipher[2] < 128:
                    risk = "HIGH"
                    recommendations.append(
                        "Use stronger encryption."
                    )

                if protocol == "TLSv1.2":
                    recommendations.append(
                        "Prefer TLS 1.3 where supported."
                    )

                if not recommendations:
                    recommendations.append(
                        "Maintain certificate renewal and "
                        "secure TLS configuration."
                    )

                result["risk_level"] = risk
                result["recommendations"] = recommendations

    except ssl.SSLCertVerificationError as error:
        result["status"] = "CERTIFICATE_ERROR"
        result["risk_level"] = "HIGH"
        result["error"] = str(error)
        result["recommendations"].append(
            "Review certificate validity, hostname and trust chain."
        )

    except ssl.SSLError as error:
        result["status"] = "TLS_ERROR"
        result["error"] = str(error)
        result["recommendations"].append(
            "Review TLS compatibility and server configuration."
        )

    except OSError as error:
        result["status"] = "CONNECTION_ERROR"
        result["error"] = str(error)
        result["recommendations"].append(
            "Verify hostname, network and port availability."
        )

    return result


def generate_report(hosts, output_dir, port=443):
    findings = [
        scan_tls(host, port)
        for host in hosts
    ]

    report = {
        "project": "CryptoBOM-Guard",
        "module": "TLS/SSL Security Scanner",
        "version": VERSION,
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "assessment_type": "Educational prototype",
        "limitations": (
            "Checks a single negotiated TLS connection "
            "per host. Does not enumerate all supported "
            "protocols or cipher suites and does not "
            "certify post-quantum readiness."
        ),
        "summary": {
            "total_hosts": len(findings),
            "successful": sum(
                f["status"] == "SUCCESS"
                for f in findings
            ),
            "failed": sum(
                f["status"] != "SUCCESS"
                for f in findings
            ),
            "high_risk": sum(
                f["risk_level"] == "HIGH"
                for f in findings
            ),
            "medium_risk": sum(
                f["risk_level"] == "MEDIUM"
                for f in findings
            ),
            "low_risk": sum(
                f["risk_level"] == "LOW"
                for f in findings
            ),
            "unknown_risk": sum(
                f["risk_level"] == "UNKNOWN"
                for f in findings
            )
        },
        "findings": findings
    }

    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)

    report_path = output / "tls_report.json"

    report_path.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    print("\nCryptoBOM-Guard TLS Security Report")
    print("-" * 45)

    for finding in findings:
        print(
            f"{finding['host']} | "
            f"{finding['status']} | "
            f"{finding['tls_version']} | "
            f"Risk: {finding['risk_level']}"
        )

    print(f"\nReport saved: {report_path}")

    return report


def main():
    parser = argparse.ArgumentParser(
        description="CryptoBOM-Guard TLS Security Scanner"
    )

    parser.add_argument(
        "--hosts",
        nargs="+",
        required=True,
        help="Authorized hostnames to scan"
    )

    parser.add_argument(
        "--port",
        type=int,
        default=443
    )

    parser.add_argument(
        "--out",
        default="output"
    )

    args = parser.parse_args()

    generate_report(
        args.hosts,
        args.out,
        args.port
    )


if __name__ == "__main__":
    main()
