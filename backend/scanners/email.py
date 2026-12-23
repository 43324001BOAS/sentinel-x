from email import policy
from email.parser import BytesParser
import re
def analyze_email(raw):
    msg=BytesParser(policy=policy.default).parsebytes(raw)
    headers={k:str(msg.get(k,"")) for k in ["From","Reply-To","Return-Path","Subject","Date","Message-ID"]}
    findings=[]; score=0
    frm=headers["From"].lower(); reply=headers["Reply-To"].lower()
    if reply and frm and reply.split("@")[-1] != frm.split("@")[-1]:
        score+=25; findings.append("Reply-To domain berbeda dari From.")
    auth=str(msg.get("Authentication-Results","")).lower()
    if "spf=fail" in auth or "dkim=fail" in auth or "dmarc=fail" in auth:
        score+=30; findings.append("Authentication-Results contains SPF/DKIM/DMARC failure.")
    urls=re.findall(rb'https?://[^\s<>"\']+',raw,re.I)
    if len(urls)>10: score+=10; findings.append("Email contains many URLs.")
    return {"headers":headers,"url_count":len(urls),"urls":[u.decode("utf-8","replace")[:500] for u in urls[:50]],
            "score":min(score,100),"verdict":"MALICIOUS" if score>=80 else "SUSPICIOUS" if score>=35 else "NO_KNOWN_THREAT",
            "findings":findings}
