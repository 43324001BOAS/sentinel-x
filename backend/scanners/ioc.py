import re, ipaddress
def extract_iocs(text):
    urls=re.findall(r'https?://[^\s<>"\']+',text,re.I)
    domains=re.findall(r'(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b',text)
    ips=[]
    for x in re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b',text):
        try:
            ip=ipaddress.ip_address(x)
            if ip.is_global: ips.append(x)
        except ValueError: pass
    hashes=re.findall(r'\b[a-fA-F0-9]{32}(?:[a-fA-F0-9]{8})?(?:[a-fA-F0-9]{24})?\b',text)
    return {"urls":list(dict.fromkeys(urls)),"domains":list(dict.fromkeys(domains)),
            "public_ips":list(dict.fromkeys(ips)),"hashes":list(dict.fromkeys(hashes))}
