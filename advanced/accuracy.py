"""Evaluate AST findings against explicitly labelled synthetic cases."""
import json,subprocess,tempfile
from pathlib import Path
import sys
cases=[("a.py","hashlib.md5(b'x')",True),("b.py","# hashlib.md5(b'x')",False),("c.go","package x\nfunc f(){sha1.New()}",True),("d.c","void f(){SHA1(0,0,0);}",True),("E.java",'class E { void f(){MessageDigest.getInstance("SHA-256");}}',False),("f.cpp","void f(){ /* MD5() */ }",False)]
cases += [("G.java",'class G { void f(){MessageDigest.getInstance("MD5");}}',True),("h.cpp","void f(){MD5(nullptr,0,nullptr);}",True),("i.py","hashlib.sha256(b'x')",False),("j.go","package x\nfunc f(){sha256.New()}",False)]
tp=fp=tn=fn=0
with tempfile.TemporaryDirectory() as d:
    for name,src,expected in cases:
        p=Path(d)/name;p.write_text(src)
        found=bool(json.loads(subprocess.check_output([sys.argv[1],str(p)])))
        if expected and found:tp+=1
        elif expected:fn+=1
        elif found:fp+=1
        else:tn+=1
print(json.dumps(dict(tp=tp,fp=fp,tn=tn,fn=fn,precision=tp/(tp+fp) if tp+fp else None,recall=tp/(tp+fn) if tp+fn else None,scope="ten synthetic cases"),indent=2))
if fp or fn:raise SystemExit(1)
