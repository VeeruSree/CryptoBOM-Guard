import ast
import argparse
import json
import re
import uuid
import html

from pathlib import Path
from datetime import datetime, timezone
from collections import Counter


# ==========================================
# CryptoBOM-Guard
# Developer: Veeranna S
# Cybersecurity Internship - Infotact Solutions
# ==========================================

RULES = {
    'MD5': 95,
    'SHA-1': 90,
    'DES': 95,
    'RSA': 65,
    'ECC': 65,
    'SHA-256': 10,
    'AES': 15,
    'ML-KEM': 10
}

PATTERNS = {
    'MD5': r'\bmd5\b',
    'SHA-1': r'\bsha[-_]?1\b',
    'DES': r'\bDES\b',
    'RSA': r'\bRSA\b',
    'ECC': r'\b(ECC|ECDSA|ECDH)\b',
    'SHA-256': r'\bsha[-_]?256\b',
    'AES': r'\bAES\b',
    'ML-KEM': r'\bML[-_]?KEM\b'
}

BLOCKED_ALGORITHMS = {'MD5', 'SHA-1', 'DES'}

RECOMMENDATIONS = {
    'MD5': 'Use SHA-256 or SHA-3 where appropriate.',
    'SHA-1': 'Migrate security-sensitive hashing to SHA-256 or SHA-3.',
    'DES': 'Replace with authenticated encryption such as AES-GCM.',
    'RSA': 'Review key sizes and plan post-quantum migration.',
    'ECC': 'Assess post-quantum key exchange and signature migration.',
    'SHA-256': 'Retain where appropriate and review usage context.',
    'AES': 'Verify key length, mode and nonce management.',
    'ML-KEM': 'Verify FIPS 203 implementation and integration.'
}


# ==========================================
# Risk Classification
# ==========================================

def severity(risk):
    if risk >= 80:
        return 'HIGH'
    if risk >= 40:
        return 'MEDIUM'
    return 'LOW'


# ==========================================
# Cryptographic Scanner
# ==========================================

def scan(root):
    findings = []

    for p in sorted(root.rglob('*')):

        try:
            if (
                not p.is_file()
                or p.is_symlink()
                or p.stat().st_size > 5000000
            ):
                continue

            raw = p.read_bytes()
            loc = str(p.relative_to(root))

        except OSError as exc:
            print(f'Warning: Unable to read {p}: {exc}')
            continue

        if raw.startswith(b'\x7fELF'):
            lines = [(0, raw.decode('latin1'))]
            layer = 'ELF signature'

        elif p.suffix in (
            '.py', '.java', '.go',
            '.cpp', '.conf'
        ):
            layer = 'source'
            source = raw.decode(
                'utf8',
                errors='replace'
            )

            if p.suffix == '.py':
                try:
                    lines = [
                        (node.lineno, ast.unparse(node.func))
                        for node in ast.walk(ast.parse(source))
                        if isinstance(node, ast.Call)
                    ]

                except SyntaxError:
                    print(f'Warning: Invalid Python syntax: {loc}')
                    continue

            else:
                lines = list(
                    enumerate(source.splitlines(), 1)
                )

        else:
            continue

        for line, value in lines:
            for algorithm, pattern in PATTERNS.items():

                if re.search(pattern, value, re.I):

                    findings.append({
                        'asset': loc,
                        'line': line,
                        'algorithm': algorithm,
                        'layer': layer,
                        'risk': RULES[algorithm],
                        'owner': 'Demo team'
                    })

    return findings


# ==========================================
# Security Dashboard
# ==========================================

def generate_dashboard(rows, out, score):

    total = len(rows)

    high = sum(
        r['risk'] >= 80 for r in rows
    )

    medium = sum(
        40 <= r['risk'] < 80 for r in rows
    )

    low = sum(
        r['risk'] < 40 for r in rows
    )

    blocked = any(
        r['algorithm'] in BLOCKED_ALGORITHMS
        for r in rows
    )

    policy = 'FAIL' if blocked else 'PASS'
    policy_color = '#ef4444' if blocked else '#22c55e'

    timestamp = datetime.now(timezone.utc).strftime(
        '%d %b %Y, %H:%M UTC'
    )

    def escape(value):
        return html.escape(str(value))

    table_rows = ''

    for r in sorted(
        rows,
        key=lambda item: item['risk'],
        reverse=True
    ):

        level = severity(r['risk'])

        recommendation = RECOMMENDATIONS.get(
            r['algorithm'],
            'Review cryptographic usage.'
        )

        table_rows += f"""
        <tr data-level="{level}">
            <td>{escape(r['asset'])}</td>
            <td>{escape(r['line'])}</td>
            <td>{escape(r['algorithm'])}</td>
            <td>{escape(r['layer'])}</td>
            <td>{escape(r['risk'])}</td>
            <td>
                <span class="risk {level.lower()}">
                    {level}
                </span>
            </td>
            <td>{escape(recommendation)}</td>
        </tr>
        """

    if not rows:
        table_rows = """
        <tr>
            <td colspan="7">
                No cryptographic findings detected.
                This does not guarantee security.
            </td>
        </tr>
        """

    counts = Counter(
        r['algorithm'] for r in rows
    )

    algorithm_rows = ''

    for algorithm, count in sorted(counts.items()):
        algorithm_rows += f"""
        <div class="algorithm">
            <span>{escape(algorithm)}</span>
            <strong>{count}</strong>
        </div>
        """

    high_pct = high / total * 100 if total else 0
    medium_pct = medium / total * 100 if total else 0
    low_pct = low / total * 100 if total else 0

    score_text = f'{score}/100' if total else 'N/A'

    dashboard = f"""<!DOCTYPE html>
<html lang="en">
<head>

<meta charset="UTF-8">
<meta name="viewport"
content="width=device-width, initial-scale=1.0">

<title>CryptoBOM-Guard | Security Dashboard</title>

<style>

* {{
    box-sizing: border-box;
}}

body {{
    margin: 0;
    background: #0b1220;
    color: #e2e8f0;
    font-family: Arial, sans-serif;
}}

header {{
    background: #111c30;
    border-bottom: 1px solid #26354d;
    padding: 28px 5%;
}}

header h1 {{
    color: #38bdf8;
    margin: 0;
    font-size: 32px;
}}

header p {{
    color: #94a3b8;
    margin-bottom: 0;
}}

.container {{
    width: 92%;
    max-width: 1600px;
    margin: 30px auto;
}}

.status {{
    display: inline-block;
    background: #1e293b;
    color: #fbbf24;
    border-radius: 20px;
    padding: 8px 14px;
    font-size: 12px;
    margin-top: 15px;
}}

.cards {{
    display: grid;
    grid-template-columns:
        repeat(auto-fit, minmax(180px, 1fr));
    gap: 18px;
}}

.card, .panel {{
    background: #142034;
    border: 1px solid #26354d;
    border-radius: 14px;
    padding: 22px;
}}

.card p {{
    color: #94a3b8;
    margin-top: 0;
}}

.card h2 {{
    font-size: 36px;
    margin: 10px 0;
}}

.blue {{ color: #38bdf8; }}
.red {{ color: #f87171; }}
.yellow {{ color: #fbbf24; }}
.green {{ color: #4ade80; }}

.analytics {{
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 20px;
    margin: 25px 0;
}}

.panel h2 {{
    font-size: 20px;
    margin-top: 0;
}}

.bar {{
    height: 12px;
    background: #26354d;
    border-radius: 20px;
    overflow: hidden;
    margin: 10px 0 20px;
}}

.fill {{
    height: 100%;
    border-radius: 20px;
}}

.algorithm {{
    display: flex;
    justify-content: space-between;
    padding: 12px 0;
    border-bottom: 1px solid #26354d;
}}

.controls {{
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    margin: 20px 0;
}}

input, select, button {{
    background: #1e293b;
    border: 1px solid #334155;
    border-radius: 8px;
    padding: 12px;
    color: white;
    font-size: 14px;
}}

input {{
    flex: 1;
    min-width: 180px;
}}

button {{
    background: #0369a1;
    cursor: pointer;
}}

button:hover {{
    background: #0284c7;
}}

.table-wrapper {{
    overflow-x: auto;
}}

table {{
    width: 100%;
    border-collapse: collapse;
    min-width: 850px;
}}

th, td {{
    padding: 14px;
    text-align: left;
    border-bottom: 1px solid #26354d;
    font-size: 14px;
}}

th {{
    background: #1e293b;
    color: #7dd3fc;
}}

tr:hover {{
    background: #1a2a40;
}}

.risk {{
    padding: 6px 10px;
    border-radius: 6px;
    font-size: 12px;
    font-weight: bold;
}}

.high {{
    background: #451a1a;
    color: #fca5a5;
}}

.medium {{
    background: #422b10;
    color: #fde68a;
}}

.low {{
    background: #123524;
    color: #86efac;
}}

.notice {{
    color: #94a3b8;
    font-size: 13px;
    line-height: 1.7;
}}

footer {{
    text-align: center;
    color: #94a3b8;
    padding: 30px;
    font-size: 13px;
}}

@media (max-width: 768px) {{
    .analytics {{
        grid-template-columns: 1fr;
    }}

    header h1 {{
        font-size: 26px;
    }}
}}

.controls a {{ background:#0369a1; color:white; padding:12px; border-radius:8px; text-decoration:none; }}
</style>
</head>

<body>

<header>
    <h1>🛡️ CryptoBOM-Guard</h1>

    <p>
        Cryptographic Inventory &amp;
        Crypto-Agility Intelligence
    </p>

    <span class="status">
        EDUCATIONAL PROTOTYPE
    </span>
</header>

<main class="container">

<section class="cards">

    <div class="card">
        <p>Total Findings</p>
        <h2 class="blue">{total}</h2>
    </div>

    <div class="card">
        <p>High Risk</p>
        <h2 class="red">{high}</h2>
    </div>

    <div class="card">
        <p>Medium Risk</p>
        <h2 class="yellow">{medium}</h2>
    </div>

    <div class="card">
        <p>Low Risk</p>
        <h2 class="green">{low}</h2>
    </div>

    <div class="card">
        <p>Readiness Proxy</p>
        <h2 class="blue">{score_text}</h2>
    </div>

    <div class="card">
        <p>Security Policy</p>
        <h2 style="color:{policy_color}">
            {policy}
        </h2>
    </div>

</section>

<section class="analytics">

    <div class="panel">

        <h2>Risk Distribution</h2>

        <p>High Risk — {high}</p>

        <div class="bar">
            <div class="fill"
            style="width:{high_pct}%;
            background:#ef4444">
            </div>
        </div>

        <p>Medium Risk — {medium}</p>

        <div class="bar">
            <div class="fill"
            style="width:{medium_pct}%;
            background:#f59e0b">
            </div>
        </div>

        <p>Low Risk — {low}</p>

        <div class="bar">
            <div class="fill"
            style="width:{low_pct}%;
            background:#22c55e">
            </div>
        </div>

    </div>

    <div class="panel">

        <h2>Detected Algorithms</h2>

        {algorithm_rows or '<p>No findings available.</p>'}

    </div>

</section>

<section class="panel">

    <h2>Cryptographic Security Inventory</h2>

    <div class="controls">

        <input
            id="search"
            type="search"
            placeholder="Search asset or algorithm..."
            oninput="filterTable()"
        >

        <select
            id="riskFilter"
            onchange="filterTable()"
        >
            <option value="ALL">All Risk Levels</option>
            <option value="HIGH">High Risk</option>
            <option value="MEDIUM">Medium Risk</option>
            <option value="LOW">Low Risk</option>
        </select>

        <button onclick="downloadCSV()">
            Download CSV Report
        </button>

    </div>

    <div class="table-wrapper">

        <table id="inventory">

            <thead>
                <tr>
                    <th>Asset</th>
                    <th>Line</th>
                    <th>Algorithm</th>
                    <th>Layer</th>
                    <th>Risk Score</th>
                    <th>Severity</th>
                    <th>Recommendation</th>
                </tr>
            </thead>

            <tbody>
                {table_rows}
            </tbody>

        </table>

    </div>

</section>

<section class="panel" style="margin-top:25px">
<h2>Post-Quantum Security Assessment</h2>
<p id="pqc-status" class="notice" role="status">Loading PQC report...</p>
<div id="pqc-cards" class="cards"></div>
<h2 style="margin-top:24px">Migration Recommendations</h2>
<div class="table-wrapper"><table><thead><tr><th>Asset</th><th>Algorithm</th><th>Priority</th><th>Replacement</th><th>Recommendation</th></tr></thead><tbody id="pqc-rows"></tbody></table></div>
<p class="notice">NIST FIPS 203: ML-KEM (key establishment) | FIPS 204: ML-DSA | FIPS 205: SLH-DSA (digital signatures). Recommendations require usage-context review.</p>
<div class="controls">
<a href="pqc_report.json" download>Download PQC JSON</a>
<a href="cbom.json" download>Download CBOM JSON</a>
<a href="findings.json" download>Download Findings JSON</a>
</div>
</section>
<script>
(async function () {{
 const status = document.getElementById('pqc-status');
 try {{
  const response = await fetch('pqc_report.json', {{cache:'no-store'}});
  if (!response.ok) throw new Error('HTTP ' + response.status);
  const report = await response.json();
  if (!report.summary || !Array.isArray(report.findings)) throw new Error('Invalid report');
  const metrics = [['Quantum Vulnerable','quantum_vulnerable','red'],['Legacy Insecure','legacy_insecure','red'],['Context Review','context_review','yellow'],['PQC Standards Detected','pqc_standard_detected','blue'],['Unknown','unknown','yellow']];
  for (const [label,key,color] of metrics) {{
   const card = document.createElement('div'); card.className='card';
   const p = document.createElement('p'); p.textContent=label;
   const h = document.createElement('h2'); h.className=color; h.textContent=report.summary[key] ?? 'N/A';
   card.append(p,h); document.getElementById('pqc-cards').append(card);
  }}
  const ranks = {{CRITICAL:0,HIGH:1,MEDIUM:2,LOW:3}};
  const findings = [...report.findings].sort((a,b)=>(ranks[a.migration_priority] ?? 9)-(ranks[b.migration_priority] ?? 9));
  for (const finding of findings) {{
   const tr=document.createElement('tr');
   for (const key of ['asset','algorithm','migration_priority','suggested_replacement','migration_recommendation']) {{
    const td=document.createElement('td'); td.textContent=finding[key] ?? 'N/A'; tr.append(td);
   }}
   document.getElementById('pqc-rows').append(tr);
  }}
  status.textContent='Report generated: '+(report.generated_at ?? 'Unknown')+' | Educational assessment; not a compliance certification.';
 }} catch (error) {{ status.textContent='PQC report unavailable. Generate the report and serve the dashboard over HTTP. '+error.message; }}
}})();
</script>

<section class="panel" style="margin-top:25px">
<h2>TLS/SSL Security Assessment</h2>
<p id="tls-status" class="notice" role="status">Loading TLS report...</p>
<div id="tls-cards" class="cards"></div>
<h2 style="margin-top:24px">Certificate and Connection Details</h2>
<div class="table-wrapper"><table><thead><tr><th>Host / Port</th><th>Status</th><th>Protocol</th><th>Cipher / Bits</th><th>Issuer</th><th>Verified</th><th>Expiry (UTC)</th><th>Days at Scan</th><th>Risk</th><th>Recommendations</th></tr></thead><tbody id="tls-rows"></tbody></table></div>
<p id="tls-limitations" class="notice"></p>
<div class="controls"><a href="tls_report.json" download>Download TLS JSON Report</a></div>
</section>
<script>
(async function () {{
 const status = document.getElementById('tls-status');
 try {{
  const response = await fetch('tls_report.json', {{cache:'no-store'}});
  if (!response.ok) throw new Error('HTTP '+response.status);
  const report = await response.json();
  if (!report.summary || !Array.isArray(report.findings)) throw new Error('Invalid TLS report');
  const metrics = [['Total Hosts','total_hosts','blue'],['Successful','successful','green'],['Failed','failed','red'],['High Risk','high_risk','red'],['Medium Risk','medium_risk','yellow'],['Low Risk','low_risk','green'],['Unknown Risk','unknown_risk','yellow']];
  for (const [label,key,color] of metrics) {{
   const card=document.createElement('div'); card.className='card';
   const p=document.createElement('p'); p.textContent=label;
   const h=document.createElement('h2'); h.className=color; h.textContent=report.summary[key] ?? 'N/A';
   card.append(p,h); document.getElementById('tls-cards').append(card);
  }}
  for (const f of report.findings) {{
   const c=f.certificate || {{}};
   const tr=document.createElement('tr');
   const values=[(f.host ?? 'Unknown')+':'+(f.port ?? 'N/A'),f.status,f.tls_version,(f.cipher ?? 'N/A')+' / '+(f.cipher_bits ?? 'N/A'),c.issuer?.organizationName ?? c.issuer?.commonName,c.verified === true ? 'Yes' : c.verified === false ? 'No' : 'Not verified',c.valid_until,c.days_remaining,f.risk_level,Array.isArray(f.recommendations) ? f.recommendations.join(' ') : 'N/A'];
   for (const value of values) {{ const td=document.createElement('td'); td.textContent=value ?? 'N/A'; tr.append(td); }}
   document.getElementById('tls-rows').append(tr);
  }}
  status.textContent='Report generated: '+(report.generated_at ?? 'Unknown')+' | Educational assessment; not a compliance certification.';
  document.getElementById('tls-limitations').textContent=(report.limitations ?? 'Single negotiated connection; not a full TLS audit.')+' Certificate days remaining reflect the scan time.';
 }} catch (error) {{ status.textContent='TLS report unavailable. Generate the report and serve over HTTP. '+error.message; }}
}})();
</script>

<section class="panel" style="margin-top:25px">
<h2>Cryptographic Migration Analysis</h2>
<p id="migration-status" class="notice" role="status">Loading migration report...</p>
<div id="migration-cards" class="cards"></div>
<h2 style="margin-top:24px">Risk Score Comparison</h2>
<div id="migration-bars"></div>
<div class="table-wrapper"><table><thead><tr><th>Metric</th><th>Before Migration</th><th>After Migration</th></tr></thead><tbody id="migration-rows"></tbody></table></div>
<p id="migration-limitations" class="notice"></p>
<div class="controls"><a href="migration_comparison.json" download>Download Migration JSON Report</a></div>
</section>
<script>
(async function () {{
 const status = document.getElementById('migration-status');
 try {{
  const response = await fetch('migration_comparison.json', {{cache:'no-store'}});
  if (!response.ok) throw new Error('HTTP '+response.status);
  const report = await response.json();
  const b=report.before_migration, a=report.after_migration, c=report.comparison;
  const metrics=[['Total Findings','total_findings'],['High Risk','high_risk'],['Medium Risk','medium_risk'],['Low Risk','low_risk'],['Total Risk Score','total_risk_score'],['Average Risk Score','average_risk_score']];
  if (!b || !a || !c || !metrics.every(([,k])=>Number.isFinite(b[k]) && Number.isFinite(a[k]) && b[k]>=0 && a[k]>=0)) throw new Error('Invalid migration report');
  const reduction=c.risk_reduction_percentage;
  const cards=[['Before Risk Score',b.total_risk_score,'red'],['After Risk Score',a.total_risk_score,'blue'],['Risk Reduction',Number.isFinite(reduction)?reduction+'%':'N/A',reduction>0?'green':reduction<0?'red':'yellow'],['High Risk Reduction',b.high_risk-a.high_risk,b.high_risk>a.high_risk?'green':'yellow']];
  for (const [label,value,color] of cards) {{
   const card=document.createElement('div'); card.className='card';
   const p=document.createElement('p'); p.textContent=label;
   const h=document.createElement('h2'); h.className=color; h.textContent=value;
   card.append(p,h); document.getElementById('migration-cards').append(card);
  }}
  const max=Math.max(b.total_risk_score,a.total_risk_score,1);
  for (const [label,value,color] of [['Before Migration',b.total_risk_score,'#ef4444'],['After Migration',a.total_risk_score,a.total_risk_score<=b.total_risk_score?'#22c55e':'#ef4444']]) {{
   const p=document.createElement('p'); p.textContent=label+' — '+value;
   const bar=document.createElement('div'); bar.className='bar';
   const fill=document.createElement('div'); fill.className='fill'; fill.style.width=(100*value/max)+'%'; fill.style.background=color;
   bar.append(fill); document.getElementById('migration-bars').append(p,bar);
  }}
  for (const [label,key] of metrics) {{
   const tr=document.createElement('tr');
   for (const value of [label,b[key],a[key]]) {{ const td=document.createElement('td'); td.textContent=value; tr.append(td); }}
   document.getElementById('migration-rows').append(tr);
  }}
  status.textContent='Report generated: '+(report.generated_at ?? 'Unknown');
  document.getElementById('migration-limitations').textContent=report.limitations ?? 'Educational comparison using heuristic scores; not proof of security or PQC compliance.';
 }} catch (error) {{ status.textContent='Migration report unavailable. Generate the report and serve the dashboard over HTTP. '+error.message; }}
}})();
</script>

<p class="notice">
    Report generated: {timestamp}
    <br>
    Risk scores are prototype heuristics.
    The readiness proxy is not a validated
    post-quantum readiness assessment.
    Policy PASS does not guarantee security.
</p>

</main>

<footer>
    CryptoBOM-Guard |
    Cybersecurity Internship Project |
    Infotact Solutions |
    Developer: Veeranna S
</footer>

<script>

function filterTable() {{

    const search = document
        .getElementById('search')
        .value.toLowerCase();

    const risk = document
        .getElementById('riskFilter')
        .value;

    document.querySelectorAll(
        '#inventory tbody tr'
    ).forEach(row => {{

        const text = row.innerText.toLowerCase();

        const matchesSearch = text.includes(search);

        const matchesRisk =
            risk === 'ALL' ||
            row.dataset.level === risk;

        row.style.display =
            matchesSearch && matchesRisk
            ? '' : 'none';

    }});

}}

function downloadCSV() {{

    const rows = document.querySelectorAll(
        '#inventory tr'
    );

    const csv = [];

    rows.forEach(row => {{

        if (row.style.display === 'none') return;

        if (
            row.parentElement.tagName === 'TBODY'
            && !row.dataset.level
        ) return;

        const cells = Array.from(
            row.querySelectorAll('th, td')
        ).map(cell => {{

            let value = cell.innerText.trim();

            if (/^[=+@\\-]/.test(value)) {{
                value = "'" + value;
            }}

            return '"' +
                value.replace(/"/g, '""') +
                '"';

        }});

        csv.push(cells.join(','));

    }});

    const blob = new Blob(
        [csv.join('\\n')],
        {{type: 'text/csv;charset=utf-8;'}}
    );

    const url = URL.createObjectURL(blob);

    const link = document.createElement('a');

    link.href = url;
    link.download = 'CryptoBOM-Guard-Report.csv';

    document.body.appendChild(link);
    link.click();
    link.remove();

    setTimeout(
        () => URL.revokeObjectURL(url),
        1000
    );

}}

</script>

</body>
</html>
"""

    (out / 'dashboard.html').write_text(
        dashboard,
        encoding='utf-8'
    )


# ==========================================
# CBOM and Report Generation
# ==========================================

def export(rows, out):

    out.mkdir(
        exist_ok=True,
        parents=True
    )

    bom = {
        'bomFormat': 'CycloneDX',
        'specVersion': '1.6',
        'version': 1,
        'serialNumber': 'urn:uuid:' + str(uuid.uuid4()),
        'components': []
    }

    for i, r in enumerate(rows):

        bom['components'].append({
            'type': 'cryptographic-asset',
            'name': r['algorithm'],
            'bom-ref': f'crypto-{i}',

            'cryptoProperties': {
                'assetType': 'algorithm',
                'algorithmProperties': {
                    'primitive': 'other'
                }
            },

            'properties': [
                {
                    'name': 'guard:' + k,
                    'value': str(v)
                }
                for k, v in r.items()
            ]
        })

    (out / 'cbom.json').write_text(
        json.dumps(bom, indent=2),
        encoding='utf-8'
    )

    (out / 'findings.json').write_text(
        json.dumps(rows, indent=2),
        encoding='utf-8'
    )

    score = (
        round(
            100 - sum(
                r['risk'] for r in rows
            ) / len(rows)
        )
        if rows else 0
    )

    generate_dashboard(rows, out, score)

    print(
        f'Findings: {len(rows)} | '
        f'Readiness proxy: {score}/100'
    )

    print('Reports:', out)


# ==========================================
# Main Program
# ==========================================

if __name__ == '__main__':

    parser = argparse.ArgumentParser(
        description='CryptoBOM-Guard Security Scanner'
    )

    parser.add_argument(
        'root',
        type=Path
    )

    parser.add_argument(
        '--out',
        type=Path,
        default=Path('output')
    )

    parser.add_argument(
        '--gate',
        action='store_true'
    )

    args = parser.parse_args()

    if not args.root.is_dir():
        parser.error('root must be a directory')

    rows = scan(args.root)

    export(rows, args.out)

    blocked = any(
        r['algorithm'] in BLOCKED_ALGORITHMS
        for r in rows
    )

    if args.gate:

        print(
            'Policy:',
            'FAIL' if blocked else 'PASS'
        )

        raise SystemExit(
            1 if blocked else 0
        )
