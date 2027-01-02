"""Review-only OpenSSL hybrid group compatibility probe; never edits configuration."""
import argparse
import json
import subprocess
from pathlib import Path

GROUP = "X25519MLKEM768"

def probe():
    try:
        p = subprocess.run(["openssl","list","-tls1_3","-tls-groups"],capture_output=True,text=True,timeout=10)
        return p.returncode == 0 and GROUP in p.stdout.split()
    except (OSError, subprocess.TimeoutExpired):
        return False

def plan(local_support, peer_support=False):
    return {"group":GROUP,"protocol":"TLSv1.3","local_group_listed":bool(local_support),
            "peer_support_confirmed":bool(peer_support),
            "status":"review_candidate" if local_support and peer_support else "blocked",
            "candidate_openssl_conf":"Groups = X25519MLKEM768:X25519" if local_support and peer_support else None,
            "fallback":"X25519","rollback":"Restore the previous approved TLS group configuration.",
            "requires":["Staging handshake verifying negotiated group","Peer interoperability","Owner approval"],
            "applied":False}

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--out",required=True)
    a=p.parse_args()
    result=plan(probe())
    path=Path(a.out)
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(result,indent=2)+"\n")
if __name__=="__main__": main()
