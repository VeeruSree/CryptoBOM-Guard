
# 🛡️ CryptoBOM-Guard

### Cryptographic Inventory, Risk Assessment & Post-Quantum Migration Intelligence

![Python](https://img.shields.io/badge/Python-3.11-blue)
![Cybersecurity](https://img.shields.io/badge/Domain-Cybersecurity-red)
![GitHub Actions](https://img.shields.io/badge/Automation-GitHub_Actions-blue)
![PQC](https://img.shields.io/badge/Post--Quantum-Cryptography-purple)
![Status](https://img.shields.io/badge/Status-Working_Prototype-green)

## 🌐 Live Dashboard

[Launch CryptoBOM-Guard Dashboard](https://veerusreelata-arch.github.io/CryptoBOM-Guard/)

## 📖 Project Overview

CryptoBOM-Guard is an educational cybersecurity prototype designed to discover cryptographic algorithms, identify insecure cryptographic practices, generate a Cryptographic Bill of Materials (CBOM), and support post-quantum migration planning.

The platform combines source code analysis, heuristic risk scoring, TLS/SSL assessment, migration recommendations, automated testing, and an interactive security dashboard.

## 🎯 Project Objectives

- Discover cryptographic algorithms in source code.
- Identify legacy and potentially insecure algorithms.
- Generate a Cryptographic Bill of Materials.
- Classify findings by security risk.
- Assess post-quantum migration requirements.
- Analyze TLS connections and certificates.
- Compare vulnerable and improved code samples.
- Automate security testing and report deployment.

## 🚀 Key Features

| Feature | Description |
|---|---|
| Cryptographic Discovery | Identifies cryptographic algorithms in source files |
| CBOM Generation | Creates a structured cryptographic inventory |
| Risk Assessment | Classifies high, medium and low-risk findings |
| Security Policy | Displays sample security policy results |
| PQC Assessment | Identifies quantum-vulnerable and legacy algorithms |
| Migration Recommendations | Suggests context-dependent alternatives |
| TLS/SSL Scanner | Inspects negotiated TLS connections and certificates |
| Migration Comparison | Compares vulnerable and improved samples |
| Interactive Dashboard | Displays security findings and analysis |
| Report Export | Provides JSON and CSV reports |
| CI/CD Automation | Automates testing and dashboard deployment |

## 🏗️ System Architecture

```mermaid
flowchart TD
    A[Source Code Samples] --> B[Cryptographic Discovery Engine]
    B --> C[CBOM Generation]
    B --> D[Risk Assessment Engine]
    D --> E[PQC Assessment Engine]
    D --> F[Migration Comparison Engine]
    G[TLS Endpoint] --> H[TLS SSL Scanner]
    C --> I[Security Reports]
    E --> I
    F --> I
    H --> I
    I --> J[Interactive Dashboard]
    K[GitHub Actions CI/CD] --> I
    K --> L[GitHub Pages Deployment]
    J --> L
```

## 📁 Project Structure

```text
CryptoBOM-Guard/
├── .github/
│   └── workflows/
│       ├── cryptobom-ci.yml
│       └── dashboard-deploy.yml
├── cryptobom/
│   ├── clean/
│   ├── demo/
│   ├── output/
│   ├── guard.py
│   ├── pqc_engine.py
│   ├── tls_check.py
│   ├── tls_scanner.py
│   ├── migration_compare.py
│   └── README.md
└── README.md
```

## 💻 Technologies Used

- Python 3.11
- HTML5
- CSS3
- JavaScript
- JSON
- CSV
- Git and GitHub
- GitHub Actions
- GitHub Pages
- TLS/SSL
- Mermaid Diagrams

## ⚙️ Installation and Execution

### 1. Clone the Repository

```bash
git clone https://github.com/veerusreelata-arch/CryptoBOM-Guard.git
cd CryptoBOM-Guard/cryptobom
```

### 2. Scan Vulnerable Samples

```bash
python3 guard.py demo --out output
```

### 3. Scan Improved Samples

```bash
python3 guard.py clean --out output/clean
```

### 4. Generate Post-Quantum Assessment

```bash
python3 pqc_engine.py
```

### 5. Run TLS/SSL Assessment

```bash
python3 tls_scanner.py \
  --hosts veerusreelata-arch.github.io \
  --port 443 \
  --out output
```

### 6. Run Migration Comparison

```bash
python3 migration_compare.py
```

### 7. Validate Migration Report

```bash
python3 -m json.tool output/migration_comparison.json
```

### 8. Open Local Dashboard on macOS

```bash
open output/dashboard.html
```

For the complete deployed dashboard, use the GitHub Pages link above.

## 🔐 Cryptographic Algorithms

| Algorithm | Sample Risk | Recommendation |
|---|---|---|
| DES | High | AES-GCM |
| MD5 | High | SHA-256 or SHA-3 where appropriate |
| SHA-1 | High | SHA-256 or SHA-3 |
| RSA | Medium | Review usage and plan PQC migration |
| AES | Low | Review key size, mode and nonce management |
| SHA-256 | Low | Retain where appropriate |

Risk classifications depend on the algorithm's actual usage and implementation context.

## ⚛️ Post-Quantum Cryptography

The project references the following NIST standards for migration planning:

| Standard | Algorithm | Purpose |
|---|---|---|
| FIPS 203 | ML-KEM | Key Establishment |
| FIPS 204 | ML-DSA | Digital Signatures |
| FIPS 205 | SLH-DSA | Digital Signatures |

These are migration recommendations, not a claim that the project implements or certifies these standards.

## 📊 Migration Comparison Results

| Metric | Before | After |
|---|---:|---:|
| Total Findings | 6 | 1 |
| High Risk | 3 | 0 |
| Medium Risk | 1 | 0 |
| Low Risk | 2 | 1 |
| Total Risk Score | 370 | 10 |
| Average Risk Score | 61.67 | 10 |
| Readiness Proxy | 38/100 | 90/100 |

### Observed Sample Risk Score Reduction: 97.3%

```text
Before Migration: 370
After Migration:   10
Score Reduction:  360
Risk Reduction: 97.3%
```

The comparison demonstrates the difference between vulnerable and improved educational samples using heuristic risk scores.

## 🌍 TLS/SSL Assessment

The demonstrated TLS assessment reported:

- Connection Status: SUCCESS
- Negotiated Protocol: TLS 1.3
- Cipher: TLS_AES_128_GCM_SHA256
- Certificate Issuer: Let's Encrypt
- Certificate Verification: Successful
- Sample Risk Classification: LOW

Results represent the connection at the time of scanning.

## 📄 Generated Reports

- findings.json
- cbom.json
- pqc_report.json
- tls_report.json
- migration_comparison.json
- dashboard.html

The dashboard also provides CSV export functionality.

## 🔄 Automated CI/CD Pipeline

```mermaid
flowchart LR
    A[Code Commit] --> B[GitHub Actions]
    B --> C[Python Validation]
    C --> D[Security Testing]
    D --> E[Report Generation]
    E --> F[Report Validation]
    F --> G[Dashboard Deployment]
```

GitHub Actions automates source code validation, security sample testing, report generation and GitHub Pages deployment.

[View GitHub Actions](https://github.com/veerusreelata-arch/CryptoBOM-Guard/actions)

## 🧪 Testing and Validation

- Python syntax validation
- Vulnerable sample testing
- Improved sample testing
- JSON report validation
- TLS connection assessment
- Migration comparison testing
- Dashboard deployment verification

## 🔗 Project Resources

- [Source Code](https://github.com/veerusreelata-arch/CryptoBOM-Guard)
- [Live Dashboard](https://veerusreelata-arch.github.io/CryptoBOM-Guard/)
- [Migration Report](https://veerusreelata-arch.github.io/CryptoBOM-Guard/migration_comparison.json)
- [NIST Post-Quantum Cryptography](https://csrc.nist.gov/projects/post-quantum-cryptography)

## 🔮 Future Enhancements

- Advanced static code analysis
- Dependency and binary cryptographic discovery
- Expanded TLS protocol and cipher enumeration
- CycloneDX CBOM interoperability validation
- Automated migration verification
- Enterprise security policy integration
- Historical risk trend analysis

## ⚠️ Limitations and Disclaimer

CryptoBOM-Guard is an educational cybersecurity prototype.

Risk scores are heuristic indicators and do not represent a formal security audit. The migration comparison uses educational samples and does not prove production security or post-quantum compliance.

The TLS scanner inspects a negotiated connection and does not enumerate every supported protocol or cipher suite.

Use security scanning only on systems you own or are authorized to assess.

## 👨‍💻 Project Contributor

**Sapavath Veeranna**

Cybersecurity Project | Group 6  
Infotact Solutions

## 🙏 Acknowledgements

- Infotact Solutions
- Cybersecurity Mentors
- Project Team Members
- NIST Cryptography Resources
- Python and Open-Source Community

---

**CryptoBOM-Guard — Discover. Assess. Migrate. Secure.**
