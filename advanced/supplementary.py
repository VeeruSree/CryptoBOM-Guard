"""Bounded, review-only supplementary crypto evidence."""
import ast
import argparse
import difflib
import hashlib
import json
import sqlite3
from pathlib import Path

OIDS={"MD5":"06082a864886f70d0205","SHA-1":"06052b0e03021a","RSA":"06092a864886f70d010101","SHA-256":"0609608648016503040201"}
def binary_indicators(data):
    if len(data)>32*1024*1024: raise ValueError("size limit")
    return [{"algorithm":name,"offset":data.index(bytes.fromhex(oid)),"kind":"DER OID indicator"} for name,oid in OIDS.items() if bytes.fromhex(oid) in data]

def key_sizes(source):
    result=[]
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node,ast.Call): continue
        if not isinstance(node.func,ast.Attribute) or node.func.attr!="generate_private_key": continue
        for kw in node.keywords:
            if kw.arg=="key_size" and isinstance(kw.value,ast.Constant) and type(kw.value.value) is int:
                result.append({"line":node.lineno,"bits":kw.value.value,"kind":"literal key-size candidate"})
    return result

def dependency_closure(graph):
    result={}
    for root in graph:
        seen=set(); pending=list(graph[root])
        while pending:
            n=pending.pop()
            if n==root or n in seen: continue
            seen.add(n);pending.extend(graph.get(n,[]))
        result[root]=sorted(seen)
    return result

def migration_patch(source):
    # Only an explicitly annotated synthetic integrity example is eligible.
    old="hashlib.md5(data).hexdigest()  # cryptobom: demo-integrity"
    new="hashlib.sha256(data).hexdigest()  # cryptobom: demo-integrity"
    if source.count(old)!=1: return ""
    candidate=source.replace(old,new)
    ast.parse(candidate)
    return "".join(difflib.unified_diff(source.splitlines(True),candidate.splitlines(True),fromfile="a/demo.py",tofile="b/demo.py"))

def track(db, findings):
    with sqlite3.connect(db) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS findings (id TEXT PRIMARY KEY, asset TEXT, algorithm TEXT, status TEXT NOT NULL)")
        for row in findings:
            ident=hashlib.sha256(json.dumps([row["file"],row["algorithm"],row.get("line"),row.get("layer")]).encode()).hexdigest()
            conn.execute("INSERT OR IGNORE INTO findings VALUES (?,?,?,?)",(ident,row["file"],row["algorithm"],"open"))
        return [dict(zip(("id","asset","algorithm","status"),r)) for r in conn.execute("SELECT * FROM findings ORDER BY id")]

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--out",required=True)
    p.add_argument("--report",required=True)
    p.add_argument("--source-root",type=Path)
    p.add_argument("--binary",type=Path,action="append",default=[])
    a=p.parse_args();out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
    report=json.loads(Path(a.report).read_text())
    sample="import hashlib\ndef digest(data):\n    return hashlib.md5(data).hexdigest()  # cryptobom: demo-integrity\n"
    result={"oid_indicators":binary_indicators(bytes.fromhex(OIDS["RSA"])),"key_sizes":key_sizes("rsa.generate_private_key(public_exponent=65537,key_size=2048)"),"transitive_dependencies":dependency_closure({"app":["lib"],"lib":["crypto"],"crypto":[]}),"remediation":track(out/"remediation.sqlite",report["findings"]),"scope":"synthetic fixtures; review only"}
    result["source_evidence"]=[]
    result["binary_evidence"]=[]
    result["scan_errors"]=[]
    if a.source_root:
        for path in sorted(a.source_root.rglob("*.py")):
            if path.is_symlink() or not path.is_file(): continue
            try:
                if path.stat().st_size>2*1024*1024: raise ValueError("source size limit")
                result["source_evidence"].extend({**r,"file":str(path)} for r in key_sizes(path.read_text()))
            except (OSError,UnicodeError,SyntaxError,ValueError) as e:
                result["scan_errors"].append({"file":str(path),"error":str(e)})
    for path in a.binary:
        try:
            if path.stat().st_size>32*1024*1024: raise ValueError("binary size limit")
            result["binary_evidence"].extend({**r,"file":str(path)} for r in binary_indicators(path.read_bytes()))
        except (OSError,ValueError) as e:
            result["scan_errors"].append({"file":str(path),"error":str(e)})
    (out/"supplementary.json").write_text(json.dumps(result,indent=2))
    (out/"migration.patch").write_text(migration_patch(sample))
if __name__=="__main__": main()
