"""Transparent educational prioritization, not a probability of compromise."""
import math
def assess(row, context=None):
    context=context or {}
    years=context.get("retention_years")
    sensitivity=context.get("sensitivity","unknown")
    if years is not None and (isinstance(years,bool) or not isinstance(years,(int,float)) or not math.isfinite(years) or years<0):
        raise ValueError("retention_years must be finite and nonnegative")
    if sensitivity not in {"public","internal","confidential","restricted","unknown"}:
        raise ValueError("invalid sensitivity")
    algorithm=row["algorithm"].upper()
    vulnerable=algorithm.startswith(("RSA","ECC","ECDSA","ECDH","DH","DSA"))
    unknown=row.get("risk",0)==0 or sensitivity=="unknown" or years is None
    base=70 if vulnerable else 0
    exposure=min(20,years*2) if vulnerable and years is not None else 0
    impact={"public":0,"internal":3,"confidential":7,"restricted":10,"unknown":0}[sensitivity] if vulnerable else 0
    score=min(100,base+exposure+impact)
    return {"quantum_priority":None if unknown else round(score,1),"classical_risk":row.get("risk"),"retention_years":years,"sensitivity":sensitivity,"status":"review_required" if unknown else "estimated","quantum_vulnerable_public_key":vulnerable}
