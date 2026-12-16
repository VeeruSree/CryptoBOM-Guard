import ast, argparse, json, re, uuid, html
from pathlib import Path
RULES={'MD5':95,'SHA-1':90,'DES':95,'RSA':65,'ECC':65,'SHA-256':10,'AES':15,'ML-KEM':10}
PATTERNS={'MD5':r'\bmd5\b','SHA-1':r'\bsha[-_]?1\b','DES':r'\bDES\b','RSA':r'\bRSA\b','ECC':r'\b(ECC|ECDSA|ECDH)\b','SHA-256':r'\bsha[-_]?256\b','AES':r'\bAES\b','ML-KEM':r'\bML-KEM\b'}
def scan(root):
    findings=[]
    for p in sorted(root.rglob('*')):
        if not p.is_file() or p.is_symlink() or p.stat().st_size>5000000: continue
        raw=p.read_bytes(); loc=str(p.relative_to(root))
        if raw.startswith(b'\x7fELF'):
            lines=[(0,raw.decode('latin1'))]; layer='ELF signature'
        elif p.suffix in ('.py','.java','.go','.cpp','.conf'):
            layer='source'; s=raw.decode('utf8',errors='replace')
            if p.suffix=='.py':
                try:
                    lines=[(n.lineno,ast.unparse(n.func)) for n in ast.walk(ast.parse(s)) if isinstance(n,ast.Call)]
                except SyntaxError: continue
            else: lines=list(enumerate(s.splitlines(),1))
        else: continue
        for line,value in lines:
            for alg,pattern in PATTERNS.items():
                if re.search(pattern,value,re.I):
                    findings.append(dict(asset=loc,line=line,algorithm=alg,layer=layer,risk=RULES[alg],owner='Demo team'))
    return findings

def export(rows,out):
    out.mkdir(exist_ok=True,parents=True)
    bom={'bomFormat':'CycloneDX','specVersion':'1.6','version':1,'serialNumber':'urn:uuid:'+str(uuid.uuid4()),'components':[]}
    for i,r in enumerate(rows):
        bom['components'].append({'type':'cryptographic-asset','name':r['algorithm'],'bom-ref':f'crypto-{i}','cryptoProperties':{'assetType':'algorithm','algorithmProperties':{'primitive':'other'}},'properties':[{'name':'guard:'+k,'value':str(v)} for k,v in r.items()]})
    (out/'cbom.json').write_text(json.dumps(bom,indent=2))
    (out/'findings.json').write_text(json.dumps(rows,indent=2))
    score=round(100-sum(r['risk'] for r in rows)/len(rows)) if rows else 0
    body=''.join('<tr>'+''.join('<td>'+html.escape(str(r[k]))+'</td>' for k in ('asset','line','algorithm','layer','risk'))+'</tr>' for r in rows)
    (out/'dashboard.html').write_text(f'''<!doctype html><meta charset="utf-8"><title>CryptoBOM Guard</title><style>body{{font:18px Arial;background:#edf2f7;color:#142b43;margin:55px}}h1{{font-size:42px}}section{{display:flex;gap:20px}}article,table{{background:white;padding:24px;border-radius:12px}}article{{flex:1}}strong{{font-size:40px;display:block}}table{{width:100%;border-collapse:collapse;margin-top:25px}}td,th{{padding:16px;text-align:left;border-bottom:1px solid #ddd}}th{{background:#173b56;color:white}}</style><h1>CryptoBOM-Guard</h1><p>Local cryptographic inventory | Prototype scan results</p><section><article>Findings<strong>{len(rows)}</strong></article><article>High risk (80+)<strong>{sum(r['risk']>=80 for r in rows)}</strong></article><article>Readiness proxy<strong>{score}/100</strong></article></section><table><tr><th>Asset</th><th>Line</th><th>Algorithm</th><th>Layer</th><th>Risk</th></tr>{body}</table><p>Heuristic scores only; not a compliance certification.</p>''')
    print(f'Findings: {len(rows)} | Readiness proxy: {score}/100')
    print('Reports:',out)
if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('root',type=Path); p.add_argument('--out',type=Path,default=Path('output')); p.add_argument('--gate',action='store_true'); a=p.parse_args()
    if not a.root.is_dir(): p.error('root must be a directory')
    rows=scan(a.root); export(rows,a.out)
    blocked=any(r['algorithm'] in ('MD5','SHA-1','DES') for r in rows)
    if a.gate: print('Policy:', 'FAIL' if blocked else 'PASS'); raise SystemExit(1 if blocked else 0)
