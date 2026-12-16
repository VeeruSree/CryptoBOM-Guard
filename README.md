
# 🛡️ CryptoBOM-Guard

### Automated Cryptographic Inventory & Crypto-Agility Engine

![Python](https://img.shields.io/badge/Python-3.10+-blue)
![Domain](https://img.shields.io/badge/Domain-Cybersecurity-red)
![Version](https://img.shields.io/badge/Version-v0.1.0--alpha-orange)
![Status](https://img.shields.io/badge/Status-Under_Development-yellow)

---

## 👨‍💻 Project Information

| Field | Details |
|---|---|
| Organization | Infotact Solutions |
| Developer | Veeranna S |
| Domain | Cyber Security |
| Project | CryptoBOM-Guard |
| Version | v0.1.0-alpha |
| Status | Prototype - Under Development |

---

## 📌 Project Overview

CryptoBOM-Guard is a cybersecurity research project designed to identify cryptographic algorithms, detect potentially insecure cryptographic practices, assess security risks, and support post-quantum cryptographic readiness.

## 🚀 Implemented Features

- Cryptographic algorithm detection
- Basic ELF binary signature scanning
- Cryptographic risk scoring
- CBOM JSON inventory generation
- Local TLS inspection
- HTML security dashboard
- Security policy gate
- Sample test cases and execution reports

## 🏗️ System Architecture

```mermaid
flowchart TD
    A[Source Code] --> B[Cryptographic Scanner]
    B --> C[Algorithm Detection]
    C --> D[Risk Assessment]
    D --> E[CBOM Generation]
    D --> F[Security Policy Gate]
    E --> G[Security Dashboard]
    F --> H[Pass or Fail]
```

## 🛠️ Technologies Used

- Python
- Abstract Syntax Tree - AST
- Regular Expressions
- HTML and CSS
- JSON
- TLS and SSL
- Git and GitHub
- CycloneDX-style CBOM

## 📂 Project Structure

```text
CryptoBOM-Guard/
├── README.md
└── cryptobom/
    ├── guard.py
    ├── tls_check.py
    ├── README.md
    ├── demo/
    ├── clean/
    └── output/
```

## ⚙️ Installation and Execution

### Clone Repository

```bash
git clone https://github.com/veerusreelata-arch/CryptoBOM-Guard.git
cd CryptoBOM-Guard/cryptobom
```

### Run Security Scanner

```bash
python3 guard.py demo --gate
```

Expected result: Policy FAIL for intentionally insecure demo fixtures.

### Run Clean Test

```bash
python3 guard.py clean --out output/clean --gate
```

Expected result: Policy PASS.

### Open Dashboard on macOS

```bash
open output/dashboard.html
```

## 📊 Sample Security Assessment

| Algorithm | Risk Score |
|---|---:|
| MD5 | 95 |
| DES | 95 |
| SHA-1 | 90 |
| RSA | 65 |
| AES | 15 |
| SHA-256 | 10 |

These are prototype heuristic scores, not certified security ratings.

## 📸 Dashboard Preview

![Security Dashboard](cryptobom/output/dashboard-render.png)

## 🎯 Future Enhancements

- Advanced cryptographic detection
- Post-quantum migration recommendations
- GitHub Actions CI/CD integration
- React-based interactive dashboard
- Rust and Go integration
- Strict CycloneDX schema validation
- Automated remediation workflows

## ⚠️ Disclaimer

This project is an educational cybersecurity prototype.
Use it only on authorized systems and source code.

---

**Cybersecurity Internship Project | Infotact Solutions | 2026**
