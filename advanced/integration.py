"""Combine evidence without claiming that TLS record versions identify algorithms."""
import argparse
import collections
import hashlib
import json
from pathlib import Path
from quantum_risk import assess

def load(p):
    return json.loads(Path(p).read_text())

def normalize(s):
    return {"SHA1":"SHA-1","SHA256":"SHA-256","EVP_md5":"MD5","EVP_sha1":"SHA-1","RSA_public_encrypt":"RSA","DES_encrypt":"DES","EVP_sha256":"SHA-256","EVP_aes_256_gcm":"AES-256-GCM"}.get(s,s)

def combine(legacy, ast, binary, tls):
    rows = {}
    def add(layer, file, line, algorithm, source, risk):
        key = (layer, file, line, normalize(algorithm))
        row = rows.setdefault(key, dict(layer=layer,file=file,line=line,algorithm=key[-1],risk=risk,sources=[]))
        row["risk"] = max(row["risk"],risk)
        if source not in row["sources"]: row["sources"].append(source)
    for r in legacy: add(r["layer"],r["asset"],r["line"],r["algorithm"],"python",r["risk"])
    for r in ast: add("source",Path(r["file"]).name,r["line"],r["algorithm"],"ast",90)
    for r in binary:
        a=normalize(r["symbol"])
        add("binary",r["file"],0,a,"elf/docker",90 if a in {"MD5","SHA-1","DES","RC4"} else 0)
    return {"findings":list(rows.values()),"tls_evidence":tls}

def cbom(report):
    components=[]
    owners={}
    dependencies=[]
    for r in report["findings"]:
        ident=hashlib.sha256(json.dumps([r["layer"],r["file"],r["line"],r["algorithm"]]).encode()).hexdigest()
        owner=hashlib.sha256(json.dumps(["asset",r["layer"],r["file"]]).encode()).hexdigest()
        if owner not in owners:
            owners[owner]=[]
            components.append({"type":"file","name":r["file"],"bom-ref":owner,"properties":[{"name":"guard:layer","value":r["layer"]}]})
        owners[owner].append(ident)
        dependencies.append({"ref":ident,"dependsOn":[]})
        components.append({"type":"cryptographic-asset","name":r["algorithm"],"bom-ref":ident,
          "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"other"}},
          "properties":[{"name":"guard:"+k,"value":str(r[k])} for k in ("layer","file","line","risk")]+[{"name":"guard:sources","value":",".join(r["sources"])}]})
    return {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":components,
       "dependencies":[{"ref":owner,"dependsOn":sorted(set(refs))} for owner,refs in owners.items()]+dependencies,
       "properties":[{"name":"guard:tls-evidence-count","value":str(len(report["tls_evidence"]))}]}

def high_counts(report):
    return collections.Counter((r["layer"],r["file"],r["algorithm"]) for r in report["findings"] if r["risk"]>=80)

def regressions(base,current):
    return list((high_counts(current)-high_counts(base)).elements())

def proposals(report):
    advice={"MD5":"Review purpose; use SHA-256 for suitable integrity hashing, or a password KDF for passwords.",
    "SHA-1":"Review signature or hashing protocol; migrate to approved modern hash.",
    "DES":"Plan authenticated encryption migration with key and nonce management.",
    "RSA":"Assess ML-KEM for key establishment or ML-DSA for signatures; review protocol compatibility."}
    return [dict(file=r["file"],algorithm=r["algorithm"],recommendation=advice[r["algorithm"]]) for r in report["findings"] if r["algorithm"] in advice]

def main():
    p=argparse.ArgumentParser()
    for k in ("legacy","ast","binary","tls","out"): p.add_argument("--"+k,required=True)
    p.add_argument("--baseline")
    p.add_argument("--risk-context",help="JSON mapping of asset names to retention and sensitivity")
    a=p.parse_args()
    report=combine(*(load(getattr(a,k)) for k in ("legacy","ast","binary","tls")))
    context=load(a.risk_context) if a.risk_context else {}
    for row in report["findings"]:
        row["quantum_assessment"]=assess(row,context.get(row["file"]))
    out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
    for name,obj in [("unified",report),("cbom",cbom(report)),("proposals",proposals(report))]:
        (out/(name+".json")).write_text(json.dumps(obj,indent=2))
    if a.baseline and regressions(load(a.baseline),report): raise SystemExit("New high-risk findings detected")
if __name__=="__main__": main()
