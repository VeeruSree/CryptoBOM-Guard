
# 🛡️ CryptoBOM-Guard

### Automated Cryptographic Inventory & Crypto-Agility Engine

![Python](https://img.shields.io/badge/Python-3.10+-blue)
![Domain](https://img.shields.io/badge/Domain-Cybersecurity-red)
![Version](https://img.shields.io/badge/Version-v0.1.0--alpha-orange)
![Status](https://img.shields.io/badge/Status-Active_Development-yellow)

[![Security CI](https://github.com/veerusreelata-arch/CryptoBOM-Guard/actions/workflows/cryptobom-ci.yml/badge.svg)](https://github.com/veerusreelata-arch/CryptoBOM-Guard/actions/workflows/cryptobom-ci.yml)
[![Dashboard Deployment](https://github.com/veerusreelata-arch/CryptoBOM-Guard/actions/workflows/dashboard-deploy.yml/badge.svg)](https://github.com/veerusreelata-arch/CryptoBOM-Guard/actions/workflows/dashboard-deploy.yml)

---

## 🌐 Live Security Dashboard

[🚀 Launch CryptoBOM-Guard Dashboard](https://veerusreelata-arch.github.io/CryptoBOM-Guard/)

Explore cryptographic inventory, algorithm detection, risk assessment, and prototype security scan results.

---

## 👨‍💻 Project Information

| Field | Details |
|---|---|
| Organization | Infotact Solutions |
| Developer | Veeranna S |
| Domain | Cybersecurity |
| Project | CryptoBOM-Guard |
| Version | v0.1.0-alpha |
| Status | Working Prototype - Under Development |
| CI/CD | GitHub Actions |
| Hosting | GitHub Pages |
| Year | 2026 |

---

## 📌 Project Overview

CryptoBOM-Guard is an educational cybersecurity research project designed to identify cryptographic algorithms, detect potentially insecure cryptographic practices, assess security risks, and support future post-quantum cryptographic readiness.

The project generates a Cryptographic Bill of Materials (CBOM), evaluates cryptographic risks, and presents scan results through a web-based security dashboard.

## 🎯 Project Objectives

- Identify cryptographic algorithms in source code.
- Detect potentially insecure cryptographic practices.
- Generate structured cryptographic inventories.
- Assess cryptographic risks.
- Implement automated security policy checks.
- Support future post-quantum migration planning.
- Visualize security findings through a web dashboard.

## 🚀 Implemented Features

- Cryptographic algorithm detection
- Basic ELF binary signature scanning
- Cryptographic risk scoring
- CBOM JSON inventory generation
- Local TLS inspection
- HTML security dashboard
- Security policy gate
- Sample test cases and execution reports
- GitHub Actions security CI
- Automated dashboard deployment
- GitHub Pages live hosting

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
    G --> I[GitHub Pages]
    J[GitHub Actions] --> B
    J --> I
```

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python 3.10+ | Core scanning engine |
| AST | Python source code analysis |
| Regular Expressions | Pattern detection |
| HTML and CSS | Security dashboard |
| JSON | Structured security reports |
| TLS and SSL | Connection inspection |
| CycloneDX-style CBOM | Cryptographic inventory |
| Git and GitHub | Version control |
| GitHub Actions | CI/CD automation |
| GitHub Pages | Dashboard hosting |

## 📂 Project Structure

```text
CryptoBOM-Guard/
├── .github/
│   └── workflows/
│       ├── cryptobom-ci.yml
│       └── dashboard-deploy.yml
├── .gitattributes
├── README.md
└── cryptobom/
    ├── guard.py
    ├── tls_check.py
    ├── README.md
    ├── demo/
    ├── clean/
    └── output/
        ├── cbom.json
        ├── findings.json
        ├── tls.json
        ├── dashboard.html
        ├── dashboard-render.png
        └── clean/
```

## ⚙️ Installation and Execution

### Prerequisites

- Python 3.10 or later
- Git
- Web browser
- macOS, Linux, or a compatible Python environment

### Step 1: Clone Repository

```bash
git clone https://github.com/veerusreelata-arch/CryptoBOM-Guard.git
cd CryptoBOM-Guard/cryptobom
```

### Step 2: Verify Python

```bash
python3 --version
```

### Step 3: Run Security Scanner

```bash
python3 guard.py demo --gate
```

Expected result: Policy FAIL with exit code 1 for intentionally insecure demo fixtures.

### Step 4: Run Clean Test

```bash
python3 guard.py clean --out output/clean --gate
```

Expected result: Policy PASS with exit code 0.

### Step 5: Open Dashboard on macOS

```bash
open output/dashboard.html
```

## 📊 Sample Security Assessment

| Algorithm | Risk Score | Risk Level |
|---|---:|---|
| MD5 | 95 | High |
| DES | 95 | High |
| SHA-1 | 90 | High |
| RSA | 65 | Medium |
| AES | 15 | Low |
| SHA-256 | 10 | Low |

### Prototype Scan Summary

| Metric | Result |
|---|---:|
| Total Findings | 6 |
| High-Risk Findings | 3 |
| Medium-Risk Findings | 1 |
| Low-Risk Findings | 2 |
| Readiness Proxy | 38/100 |

These are prototype heuristic scores, not certified security ratings. Actual cryptographic security depends on implementation, configuration, key size, and usage.

## 📸 Dashboard Preview

![CryptoBOM-Guard Security Dashboard](cryptobom/output/dashboard-render.png)

[View Live Dashboard](https://veerusreelata-arch.github.io/CryptoBOM-Guard/)

## 🔄 CI/CD Automation

The repository includes two GitHub Actions workflows:

### Security CI

- Automated prototype security checks
- Continuous integration workflow
- Security policy gate testing

### Dashboard Deployment

- Automated dashboard publishing
- GitHub Pages deployment
- Online access to prototype scan results

[View GitHub Actions](https://github.com/veerusreelata-arch/CryptoBOM-Guard/actions)

## 📅 Development Roadmap

- [x] Project repository setup
- [x] Initial Python scanning prototype
- [x] Cryptographic algorithm detection
- [x] Risk scoring
- [x] CBOM JSON generation
- [x] Local TLS inspection
- [x] Security policy gate
- [x] HTML dashboard
- [x] GitHub Actions CI setup
- [x] GitHub Pages deployment
- [ ] Advanced interactive dashboard
- [ ] Advanced cryptographic detection
- [ ] Post-quantum migration recommendations
- [ ] Rust and Go engine integration
- [ ] React-based dashboard
- [ ] Strict CycloneDX schema validation
- [ ] Automated remediation workflows
- [ ] Versioned GitHub release
- [ ] Final project validation and documentation

## ⚠️ Limitations and Disclaimer

CryptoBOM-Guard is an educational cybersecurity prototype.

The current implementation uses heuristic detection and risk scoring. It may produce false positives or false negatives and is not a substitute for a professional security audit.

The demo files are intentionally insecure detection fixtures and are not production services.

Use this project only on authorized systems and source code.

## 👨‍💻 Developer

**Veeranna S**

Cybersecurity Internship Project

Infotact Solutions | 2026

[GitHub Profile](https://github.com/veerusreelata-arch)

---

**CryptoBOM-Guard | Discover. Assess. Secure.**

**Cybersecurity Internship Project | Infotact Solutions | 2026**
