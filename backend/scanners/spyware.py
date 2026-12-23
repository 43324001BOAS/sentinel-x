from .common import analyze_bytes, verdict

DEFAULT_IOCS = [
    "pegasus","persistenceagent","bh","com.apple.private",
    "com.android.system","ghost","stalkerware","mspy","flexispy"
]
def analyze_spyware_artifact(name,data,iocs=None):
    terms=[x.lower() for x in (iocs or DEFAULT_IOCS)]
    low=data.lower(); hits=[x for x in terms if x.encode() in low]
    score=min(90,len(hits)*25)
    base=analyze_bytes(name,data,"forensic_artifact")
    score=max(score,base["score"])
    return {"name":name,"sha256":base["sha256"],"score":score,"verdict":verdict(score),
            "indicator_hits":hits,"findings":["IOC string matches are leads for manual forensic validation." ] if hits else [],
            "scope":"Static indicator triage only. Not a Pegasus/Ghost detector and cannot certify device integrity.",
            "recommendation":"Preserve original evidence, document acquisition, and use a validated mobile forensic workflow."}
