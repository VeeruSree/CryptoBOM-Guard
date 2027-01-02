"""Explicit asset ownership and criticality metadata; unknown is never inferred."""
import json
import argparse
from pathlib import Path

def enrich(report, inventory):
    result=[]
    for row in report["findings"]:
        meta=inventory.get(row["file"], {})
        tier=meta.get("tier","unknown")
        if tier not in ("0","1","2","3","unknown"):
            raise ValueError("Invalid tier")
        result.append({**row,"owner":meta.get("owner","unassigned"),"tier":tier})
    return {"findings":result,"unassigned":sum(r["owner"]=="unassigned" for r in result)}

def main():
    p=argparse.ArgumentParser()
    for name in ("report","inventory","out"): p.add_argument("--"+name,required=True)
    a=p.parse_args()
    result=enrich(json.loads(Path(a.report).read_text()),json.loads(Path(a.inventory).read_text()))
    Path(a.out).write_text(json.dumps(result,indent=2)+"\n")
if __name__=="__main__": main()
