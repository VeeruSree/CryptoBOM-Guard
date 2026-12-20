
<div align="center">

# 🛡️ CryptoBOM-Guard

### Cryptographic Inventory, Risk Assessment & Post-Quantum Migration Intelligence

![Python](https://img.shields.io/badge/Python-3.11-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Cybersecurity](https://img.shields.io/badge/Domain-Cybersecurity-E53935?style=for-the-badge)
![GitHub Actions](https://img.shields.io/badge/Automation-GitHub_Actions-2088FF?style=for-the-badge&logo=githubactions&logoColor=white)
![PQC](https://img.shields.io/badge/Post--Quantum-Cryptography-7C3AED?style=for-the-badge)
![Status](https://img.shields.io/badge/Status-Working_Prototype-22C55E?style=for-the-badge)
![Version](https://img.shields.io/badge/Prototype-v0.1.0-blue?style=for-the-badge)

**Discover. Assess. Migrate. Secure.**

An educational cybersecurity platform for cryptographic discovery, security risk assessment, crypto-agility and post-quantum migration planning.

[![Live Dashboard](https://img.shields.io/badge/Launch-Live_Dashboard-0284C7?style=for-the-badge)](https://veerusreelata-arch.github.io/CryptoBOM-Guard/)
[![Source Code](https://img.shields.io/badge/View-Source_Code-181717?style=for-the-badge&logo=github)](https://github.com/veerusreelata-arch/CryptoBOM-Guard)
[![GitHub Actions](https://img.shields.io/badge/View-CI%2FCD_Pipeline-16A34A?style=for-the-badge)](https://github.com/veerusreelata-arch/CryptoBOM-Guard/actions)

**Cybersecurity Project | Group 6 | Infotact Solutions**

</div>

---

## Advanced implementation — review branch

The advanced educational prototype is available in [Pull Request #1](https://github.com/veerusreelata-arch/CryptoBOM-Guard/pull/1). The existing live dashboard remains the legacy deployment.

| Module | Scope |
|---|---|
| Rust / Tree-sitter | Python, Go, C, C++, Java direct weak-hash call indicators |
| ELF / Docker | Symbol tables and bounded Docker-save archive layers |
| Go / libpcap | Offline PCAP TLS hello framing evidence |
| Unified evidence | CycloneDX 1.6 schema validation, demo baseline gate |
| React / D3 | Algorithm chart and evidence table, Chromium smoke test |
| PQC | Review-only recommendations; no automatic algorithm substitution |

[Advanced technical guide](advanced/README.md) · [Final testing guide](advanced/FINAL-TESTING.md)

Previously verified: Advanced CI [#7](https://github.com/veerusreelata-arch/CryptoBOM-Guard/actions/runs/50602601102), [#8](https://github.com/veerusreelata-arch/CryptoBOM-Guard/actions/runs/50602605337), Security CI [#24](https://github.com/veerusreelata-arch/CryptoBOM-Guard/actions/runs/50602605400). New dependency audit and proposal dry-run checks require fresh CI results. Ten synthetic accuracy cases do not establish real-world accuracy. The manual PR publishing step remains unverified.

## 📑 Table of Contents

- [Project Overview](#-project-overview)
- [Project Highlights](#-project-highlights)
- [Live Dashboard](#-live-dashboard)
- [Project Objectives](#-project-objectives)
- [Key Features](#-key-features)
- [System Architecture](#-system-architecture)
- [Project Structure](#-project-structure)
- [Technologies Used](#-technologies-used)
- [Installation and Execution](#-installation-and-execution)
- [Cryptographic Algorithms](#-cryptographic-algorithms)
- [Post-Quantum Cryptography](#-post-quantum-cryptography)
- [Migration Comparison Results](#-migration-comparison-results)
- [TLS/SSL Assessment](#-tlsssl-assessment)
- [Generated Reports](#-generated-reports)
- [Automated CI/CD Pipeline](#-automated-cicd-pipeline)
- [Testing and Validation](#-testing-and-validation)
- [Project Screenshots](#-project-screenshots)
- [Project Status](#-project-status)
- [Future Enhancements](#-future-enhancements)
- [Limitations and Disclaimer](#-limitations-and-disclaimer)
- [Project Contributor](#-project-contributor)
- [Acknowledgements](#-acknowledgements)

---

## 📖 Project Overview

CryptoBOM-Guard is an educational cybersecurity prototype designed to discover cryptographic algorithms, identify potentially insecure cryptographic practices, generate a Cryptographic Bill of Materials (CBOM), and support post-quantum migration planning.

The platform combines source code analysis, heuristic risk scoring, TLS/SSL assessment, migration recommendations, automated testing, structured reporting, and an interactive security dashboard.

### Problem Statement

Modern software applications rely heavily on cryptographic algorithms to protect sensitive information.

However, organizations may face challenges such as:

- Limited visibility into cryptographic assets.
- Continued use of legacy algorithms.
- Insecure cryptographic implementations.
- Difficulty identifying quantum-vulnerable algorithms.
- Limited automated cryptographic inventory management.
- Complex post-quantum migration planning.

### Proposed Solution

CryptoBOM-Guard provides a unified educational platform to discover, classify, assess and report cryptographic assets while supporting security improvement and migration planning.

---

## 🏆 Project Highlights

<div align="center">

| Performance Indicator | Demonstrated Result |
|---|---:|
| Cryptographic Algorithms Detected | 6 |
| Findings Before Migration | 6 |
| Findings After Migration | 1 |
| High-Risk Findings Before Migration | 3 |
| High-Risk Findings After Migration | 0 |
| Before Migration Risk Score | 370 |
| After Migration Risk Score | 10 |
| Sample Risk Score Reduction | **97.3%** |
| Readiness Proxy Improvement | **38/100 → 90/100** |
| Negotiated TLS Protocol | TLS 1.3 |
| TLS Certificate Verification | Successful |
| Security CI Run #18 | Passed |
| Dashboard Deployment Run #17 | Passed |

</div>

> Results are based on educational test samples and heuristic scoring. They do not constitute a formal security audit or post-quantum compliance certification.

---

## 🌐 Live Dashboard

Explore the deployed CryptoBOM-Guard security dashboard.

### [🚀 Launch CryptoBOM-Guard Dashboard](https://veerusreelata-arch.github.io/CryptoBOM-Guard/)

The dashboard includes:

- Cryptographic security overview.
- Risk distribution visualization.
- Detected algorithm inventory.
- Security policy assessment.
- Search and risk filtering.
- Post-quantum security assessment.
- Migration recommendations.
- TLS/SSL certificate assessment.
- Before-and-after migration comparison.
- JSON report downloads.
- CSV report export.

---

## 🎯 Project Objectives

- Discover cryptographic algorithms in source code.
- Identify legacy and potentially insecure algorithms.
- Generate a Cryptographic Bill of Materials.
- Classify findings by security risk.
- Assess post-quantum migration requirements.
- Analyze TLS connections and certificates.
- Compare vulnerable and improved code samples.
- Generate structured security reports.
- Visualize cryptographic security findings.
- Automate security testing and report deployment.

---

## 🚀 Key Features

| Module | Description |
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
| Search and Filtering | Filters cryptographic inventory findings |
| Report Export | Provides JSON and CSV reports |
| CI/CD Automation | Automates testing and dashboard deployment |

---

## 🏗️ System Architecture

```mermaid
flowchart TD
    A[Source Code Samples] --> B[Cryptographic Discovery Engine]
    B --> C[CBOM Generation]
    B --> D[Risk Assessment Engine]
    D --> E[Security Policy Assessment]
    D --> F[PQC Assessment Engine]
    D --> G[Migration Comparison Engine]
    H[TLS Endpoint] --> I[TLS SSL Scanner]
    C --> J[Security Reports]
    E --> J
    F --> J
    G --> J
    I --> J
    J --> K[Interactive Dashboard]
    L[GitHub Actions CI/CD] --> J
    L --> M[GitHub Pages Deployment]
    K --> M
```

### Application Workflow

```mermaid
flowchart LR
    A[Input Source Files] --> B[Discover Algorithms]
    B --> C[Generate Inventory]
    C --> D[Assess Risk]
    D --> E[Recommend Migration]
    E --> F[Generate Reports]
    F --> G[Visualize Results]
```

### Core Components

| Component | Responsibility |
|---|---|
| guard.py | Cryptographic discovery, risk assessment and dashboard generation |
| pqc_engine.py | Post-quantum assessment and migration recommendations |
| tls_check.py | Initial TLS connection assessment utility |
| tls_scanner.py | TLS connection and certificate security assessment |
| migration_compare.py | Before-and-after risk comparison |
| GitHub Actions | Automated testing and deployment |
| GitHub Pages | Public demonstration dashboard hosting |

---

## 📁 Project Structure

```text
CryptoBOM-Guard/
├── .github/
│   └── workflows/
│       ├── cryptobom-ci.yml
│       └── dashboard-deploy.yml
│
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
│
├── screenshots/
│   ├── README.md
│   └── Project demonstration images
│
├── .gitattributes
└── README.md
```

---

## 💻 Technologies Used

| Technology | Purpose |
|---|---|
| Python 3.11 | Core application development |
| HTML5 | Dashboard structure |
| CSS3 | Dashboard design and styling |
| JavaScript | Dashboard interaction |
| JSON | Structured security reports |
| CSV | Tabular report export |
| Git | Version control |
| GitHub | Source code management |
| GitHub Actions | Automated CI/CD |
| GitHub Pages | Dashboard deployment |
| TLS/SSL | Secure connection assessment |
| Mermaid | Architecture and workflow diagrams |

---

## ⚙️ Installation and Execution

### Prerequisites

- Python 3.11 recommended.
- Git installed.
- Terminal or command prompt.
- Modern web browser.
- Internet connectivity for TLS assessment.

### 1. Clone the Repository

```bash
git clone https://github.com/veerusreelata-arch/CryptoBOM-Guard.git
cd CryptoBOM-Guard/cryptobom
```

### 2. Verify Python Installation

```bash
python3 --version
```

### 3. Scan Vulnerable Samples

```bash
python3 guard.py demo --out output
```

Demonstrated output:

```text
Findings: 6
Readiness proxy: 38/100
Reports: output
```

### 4. Scan Improved Samples

```bash
python3 guard.py clean --out output/clean
```

Demonstrated output:

```text
Findings: 1
Readiness proxy: 90/100
Reports: output/clean
```

### 5. Generate Post-Quantum Assessment

```bash
python3 pqc_engine.py
```

### 6. Run TLS/SSL Assessment

```bash
python3 tls_scanner.py \
  --hosts veerusreelata-arch.github.io \
  --port 443 \
  --out output
```

### 7. Run Migration Comparison

```bash
python3 migration_compare.py
```

### 8. Validate Migration Report

```bash
python3 -m json.tool output/migration_comparison.json
```

### 9. Open Local Dashboard on macOS

```bash
open output/dashboard.html
```

Alternatively, start a local HTTP server:

```bash
python3 -m http.server 8000 --directory output
```

Open the following address in your browser:

```text
http://localhost:8000/dashboard.html
```

For the complete deployed dashboard, use the GitHub Pages link.

---

## 🔐 Cryptographic Algorithms

| Algorithm | Sample Risk | Recommendation |
|---|---|---|
| DES | High | Replace with authenticated encryption such as AES-GCM |
| MD5 | High | Use SHA-256 or SHA-3 where appropriate |
| SHA-1 | High | Migrate security-sensitive hashing to SHA-256 or SHA-3 |
| RSA | Medium | Review usage and plan post-quantum migration |
| AES | Low | Review key size, mode and nonce management |
| SHA-256 | Low | Retain where appropriate and review usage context |

Risk classifications depend on the algorithm's actual usage, configuration and implementation context.

### Demonstrated Risk Distribution

| Severity | Findings |
|---|---:|
| High | 3 |
| Medium | 1 |
| Low | 2 |
| Total | 6 |

---

## ⚛️ Post-Quantum Cryptography

Post-quantum cryptography focuses on developing cryptographic algorithms designed to resist attacks from classical and quantum computers.

CryptoBOM-Guard references the following NIST standards for migration planning:

| Standard | Algorithm | Purpose |
|---|---|---|
| FIPS 203 | ML-KEM | Key Establishment |
| FIPS 204 | ML-DSA | Digital Signatures |
| FIPS 205 | SLH-DSA | Digital Signatures |

### Demonstrated PQC Assessment

| Classification | Findings |
|---|---:|
| Quantum Vulnerable | 1 |
| Legacy Insecure | 3 |
| Context Review | 2 |
| PQC Standards Detected | 0 |
| Unknown | 0 |

### Migration Planning Workflow

```mermaid
flowchart TD
    A[Cryptographic Inventory] --> B[Assess Algorithm Usage]
    B --> C{Migration Required?}
    C -->|Yes| D[Review Suitable Alternatives]
    C -->|No| E[Retain and Monitor]
    D --> F[Plan Migration]
    F --> G[Test Improved Implementation]
    G --> H[Compare Security Findings]
```

These are migration recommendations, not a claim that the project implements or certifies these standards.

Reference: [NIST Post-Quantum Cryptography](https://csrc.nist.gov/projects/post-quantum-cryptography)

---

## 📊 Migration Comparison Results

| Metric | Before Migration | After Migration |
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
Before Migration : 370
After Migration  : 10
Score Reduction  : 360
Risk Reduction   : 97.3%
```

### Risk Reduction Formula

```text
Risk Reduction (%) =
((Before Score - After Score) / Before Score) × 100

((370 - 10) / 370) × 100 = 97.3%
```

The comparison demonstrates the difference between vulnerable and improved educational samples using heuristic risk scores.

It does not establish a measured reduction in real-world attack probability.

[View Migration Comparison JSON Report](https://veerusreelata-arch.github.io/CryptoBOM-Guard/migration_comparison.json)

---

## 🌍 TLS/SSL Assessment

The demonstrated TLS assessment reported:

| Parameter | Result |
|---|---|
| Target Host | veerusreelata-arch.github.io |
| Port | 443 |
| Connection Status | SUCCESS |
| Negotiated Protocol | TLS 1.3 |
| Cipher | TLS_AES_128_GCM_SHA256 |
| Cipher Strength | 128 bits |
| Certificate Issuer | Let's Encrypt |
| Certificate Verification | Successful |
| Sample Risk Classification | LOW |

### TLS Assessment Workflow

```mermaid
flowchart LR
    A[Authorized TLS Host] --> B[Establish TLS Connection]
    B --> C[Verify Certificate]
    C --> D[Inspect Protocol and Cipher]
    D --> E[Assess Findings]
    E --> F[Generate TLS Report]
```

Results represent the negotiated connection at the time of scanning.

---

## 📄 Generated Reports

| Report | Description | Access |
|---|---|---|
| findings.json | Cryptographic security findings | [View Report](https://veerusreelata-arch.github.io/CryptoBOM-Guard/findings.json) |
| cbom.json | Cryptographic inventory | [View Report](https://veerusreelata-arch.github.io/CryptoBOM-Guard/cbom.json) |
| pqc_report.json | Post-quantum security assessment | [View Report](https://veerusreelata-arch.github.io/CryptoBOM-Guard/pqc_report.json) |
| tls_report.json | TLS connection assessment | [View Report](https://veerusreelata-arch.github.io/CryptoBOM-Guard/tls_report.json) |
| migration_comparison.json | Before-and-after migration results | [View Report](https://veerusreelata-arch.github.io/CryptoBOM-Guard/migration_comparison.json) |
| dashboard.html | Interactive security dashboard | [Open Dashboard](https://veerusreelata-arch.github.io/CryptoBOM-Guard/) |

The dashboard also provides CSV export functionality.

---

## 🔄 Automated CI/CD Pipeline

```mermaid
flowchart LR
    A[Code Commit] --> B[GitHub Actions]
    B --> C[Python Validation]
    C --> D[Security Testing]
    D --> E[Report Generation]
    E --> F[Report Validation]
    F --> G[Dashboard Deployment]
    G --> H[GitHub Pages]
```

GitHub Actions automates:

- Repository checkout.
- Python environment setup.
- Source code validation.
- Vulnerable sample testing.
- Improved sample testing.
- Cryptographic report generation.
- PQC assessment generation.
- TLS security assessment.
- Migration comparison generation.
- JSON report validation.
- Dashboard artifact upload.
- GitHub Pages deployment.

### Demonstrated Workflow Results

| Workflow | Run | Result | Duration |
|---|---:|---|---:|
| CryptoBOM-Guard Security CI | #18 | Passed | 14 seconds |
| CryptoBOM-Guard Dashboard Deployment | #17 | Passed | 24 seconds |

These results reflect the demonstrated workflow runs on December 18, 2026.

[View GitHub Actions Workflow History](https://github.com/veerusreelata-arch/CryptoBOM-Guard/actions)

---

## 🧪 Testing and Validation

| Test | Demonstrated Status |
|---|---|
| Python syntax validation | Passed |
| Vulnerable sample testing | Passed |
| Improved sample testing | Passed |
| JSON report validation | Passed |
| TLS connection assessment | Successful |
| Migration comparison execution | Successful |
| Dashboard deployment | Successful |
| Screenshot evidence upload | Completed |

### Validation Commands

```bash
python3 -m py_compile guard.py
python3 -m py_compile pqc_engine.py
python3 -m py_compile tls_scanner.py
python3 -m py_compile migration_compare.py
```

```bash
python3 -m json.tool output/findings.json
python3 -m json.tool output/cbom.json
python3 -m json.tool output/pqc_report.json
python3 -m json.tool output/tls_report.json
python3 -m json.tool output/migration_comparison.json
```

---

## 📸 Project Screenshots

The following screenshots provide visual evidence of the CryptoBOM-Guard working prototype and project implementation.

### Project Demonstration — Screenshot 1

![CryptoBOM-Guard Screenshot 1](screenshots/Screenshot%202026-12-18%20at%207.43.36%E2%80%AFPM.png)

---

### Project Demonstration — Screenshot 2

![CryptoBOM-Guard Screenshot 2](screenshots/Screenshot%202026-12-18%20at%207.43.42%E2%80%AFPM.png)

---

### Project Demonstration — Screenshot 3

![CryptoBOM-Guard Screenshot 3](screenshots/Screenshot%202026-12-18%20at%207.43.49%E2%80%AFPM.png)

---

### Project Demonstration — Screenshot 4

![CryptoBOM-Guard Screenshot 4](screenshots/Screenshot%202026-12-18%20at%207.43.56%E2%80%AFPM.png)

---

### Project Demonstration — Screenshot 5

![CryptoBOM-Guard Screenshot 5](screenshots/Screenshot%202026-12-18%20at%207.44.03%E2%80%AFPM.png)

[📂 View All Project Screenshots](https://github.com/veerusreelata-arch/CryptoBOM-Guard/tree/main/screenshots)

---

## ✅ Project Status

- [x] Cryptographic Discovery Engine
- [x] CBOM Generation
- [x] Risk Assessment Engine
- [x] Security Policy Assessment
- [x] Interactive Dashboard
- [x] Post-Quantum Security Assessment
- [x] Migration Recommendation Engine
- [x] TLS/SSL Security Scanner
- [x] Migration Comparison Engine
- [x] JSON and CSV Reporting
- [x] Automated GitHub Actions
- [x] GitHub Pages Deployment
- [x] Project Documentation
- [x] Screenshot Evidence Upload
- [ ] Advanced Production Security Validation
- [ ] CycloneDX CBOM Interoperability Validation

**Current Status: Working Educational Prototype**

---

## 🔗 Project Resources

| Resource | Link |
|---|---|
| GitHub Repository | [Source Code](https://github.com/veerusreelata-arch/CryptoBOM-Guard) |
| Live Dashboard | [Launch Dashboard](https://veerusreelata-arch.github.io/CryptoBOM-Guard/) |
| GitHub Actions | [Workflow History](https://github.com/veerusreelata-arch/CryptoBOM-Guard/actions) |
| Screenshots | [Project Evidence](https://github.com/veerusreelata-arch/CryptoBOM-Guard/tree/main/screenshots) |
| Migration Report | [JSON Report](https://veerusreelata-arch.github.io/CryptoBOM-Guard/migration_comparison.json) |
| NIST PQC | [Official Resources](https://csrc.nist.gov/projects/post-quantum-cryptography) |
| Python | [Official Documentation](https://docs.python.org/3/) |
| CycloneDX | [Official Resources](https://cyclonedx.org/) |
| OWASP | [Security Resources](https://owasp.org/) |

---

## 🔮 Future Enhancements

### Advanced Cryptographic Discovery

- Advanced static code analysis.
- Dependency and binary cryptographic discovery.
- Expanded programming language coverage.
- Cryptographic library identification.
- Improved false-positive reduction.

### Security Intelligence

- Expanded TLS protocol and cipher enumeration.
- Certificate lifecycle monitoring.
- Historical risk trend analysis.
- Automated migration verification.
- Context-aware security recommendations.

### Enterprise Integration

- CycloneDX CBOM interoperability validation.
- Enterprise security policy integration.
- REST API development.
- Role-based access control.
- Centralized security monitoring.
- Containerized deployment.
- Multi-repository scanning.
- Automated security notifications.

These features represent proposed future development and are not claimed as implemented.

---

## ⚠️ Limitations and Disclaimer

CryptoBOM-Guard is an educational cybersecurity prototype developed for learning, research and demonstration purposes.

- Risk scores are heuristic indicators and do not represent a formal security audit.
- Source code discovery may produce false positives or miss cryptographic implementations.
- Migration comparison uses educational samples and does not prove production security.
- The readiness proxy is not a standardized post-quantum readiness measurement.
- PQC recommendations do not establish NIST compliance.
- The TLS scanner inspects a negotiated connection and does not enumerate every supported protocol or cipher suite.
- Production adoption requires additional security validation and expert review.

Use security scanning only on systems you own or are authorized to assess.

---

## 🔒 Responsible Security Usage

CryptoBOM-Guard is intended for:

- Cybersecurity education.
- Authorized security assessments.
- Cryptographic inventory research.
- Secure software development.
- Crypto-agility planning.
- Post-quantum migration research.

The project must not be used for unauthorized security testing.

---

## 👨‍💻 Project Contributor

<div align="center">

### Sapavath Veeranna

**Cybersecurity Project Contributor**

**Infotact Solutions | Cybersecurity Group 6**

Cybersecurity • Web Development • Security Automation • AI Solutions

[![GitHub](https://img.shields.io/badge/GitHub-veerusreelata--arch-181717?style=for-the-badge&logo=github)](https://github.com/veerusreelata-arch)

[![Email](https://img.shields.io/badge/Email-Contact_Me-EA4335?style=for-the-badge&logo=gmail&logoColor=white)](mailto:veerusreelata@gmail.com)

[![WhatsApp](https://img.shields.io/badge/WhatsApp-Contact_Me-25D366?style=for-the-badge&logo=whatsapp&logoColor=white)](https://wa.me/918143750467)

</div>

| Contact Information | Details |
|---|---|
| Name | Sapavath Veeranna |
| Project | CryptoBOM-Guard |
| Domain | Cybersecurity |
| Organization | Infotact Solutions |
| Group | Cybersecurity Group 6 |
| Location | Hyderabad, Telangana, India |
| Mobile | [+91 81437 50467](tel:+918143750467) |
| Email | [veerusreelata@gmail.com](mailto:veerusreelata@gmail.com) |
| GitHub | [veerusreelata-arch](https://github.com/veerusreelata-arch) |

---

## 🤝 Feedback and Collaboration

Feedback, educational discussions and responsible security research suggestions are welcome.

For project-related questions or improvement suggestions:

- [Open a GitHub Issue](https://github.com/veerusreelata-arch/CryptoBOM-Guard/issues)
- [Contact via Email](mailto:veerusreelata@gmail.com)

---

## 🙏 Acknowledgements

Special thanks to:

- Infotact Solutions.
- Cybersecurity Mentors and Trainers.
- Cybersecurity Group 6 Team Members.
- NIST Cryptography Resources.
- Python and Open-Source Community.
- GitHub Developer Community.
- Cybersecurity Researchers and Educators.

---

<div align="center">

### 🛡️ CryptoBOM-Guard

**Discover. Assess. Migrate. Secure.**

**Building Awareness for a Crypto-Agile and Quantum-Resilient Future**

Developed as an educational cybersecurity project.

**Sapavath Veeranna | Infotact Solutions | 2026**

⭐ If you find this educational project useful, consider starring the repository.

[Live Dashboard](https://veerusreelata-arch.github.io/CryptoBOM-Guard/) • [GitHub Repository](https://github.com/veerusreelata-arch/CryptoBOM-Guard) • [Contact](mailto:veerusreelata@gmail.com)

</div>
