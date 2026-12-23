import re, socket, ipaddress, requests
from urllib.parse import urlparse, urlunparse
from .common import verdict

BRAND_DOMAINS={"google":"google.com","microsoft":"microsoft.com","apple":"apple.com",
               "paypal":"paypal.com","facebook":"facebook.com","instagram":"instagram.com",
               "whatsapp":"whatsapp.com","github":"github.com","amazon":"amazon.com"}
SHORTENERS={"bit.ly","tinyurl.com","t.co","is.gd","cutt.ly","rb.gy","shorturl.at"}

def normalize_url(raw):
    raw=raw.strip()
    if not re.match(r"^https?://",raw,re.I): raw="https://"+raw
    p=urlparse(raw)
    if not p.hostname: raise ValueError("URL tidak memiliki hostname yang valid.")
    return p

def scan_url(raw, fetch=True):
    p=normalize_url(raw); host=p.hostname.lower().rstrip(".")
    score=0; findings=[]
    if p.scheme!="https": score+=10; findings.append("Tidak menggunakan HTTPS.")
    if "@" in p.netloc: score+=25; findings.append("URL menggunakan user-info (@) yang dapat menyamarkan host.")
    if len(raw)>180: score+=10; findings.append("URL sangat panjang.")
    if host.startswith("xn--") or ".xn--" in host: score+=25; findings.append("Punycode domain; periksa potensi homograph.")
    if host.count("-")>=3: score+=10; findings.append("Domain memiliki banyak tanda hubung.")
    if host in SHORTENERS: score+=15; findings.append("Menggunakan layanan URL shortener.")
    try:
        ip=ipaddress.ip_address(host)
        if not ip.is_global: score+=30; findings.append("URL mengarah ke alamat IP non-publik.")
        else: findings.append("URL menggunakan alamat IP literal.")
    except ValueError: pass
    try:
        infos=socket.getaddrinfo(host,None)
        ips=list(dict.fromkeys(x[4][0] for x in infos))
        if any(not ipaddress.ip_address(x).is_global for x in ips):
            score+=30; findings.append("DNS menghasilkan alamat non-publik; request diblokir.")
        dns={"resolved":ips[:10]}
    except Exception as e: dns={"error":str(e)[:200]}
    http={"checked":False}
    # Avoid fetching private, loopback, link-local, and reserved destinations.
    safe_ips=dns.get("resolved",[])
    if fetch and safe_ips and all(ipaddress.ip_address(x).is_global for x in safe_ips):
        try:
            r=requests.get(urlunparse(p),timeout=8,allow_redirects=False,
                           headers={"User-Agent":"SENTINEL-X-URL-Check/1.0"},stream=True)
            http={"checked":True,"status_code":r.status_code,"server":r.headers.get("server"),
                  "content_type":r.headers.get("content-type"),
                  "redirect_location":r.headers.get("location")}
            if r.is_redirect:
                score+=10; findings.append("Server merespons dengan redirect; tujuan belum otomatis diikuti.")
            r.close()
        except Exception as e: http={"checked":True,"error":str(e)[:250]}
    return {"url":raw,"host":host,"score":min(score,100),"verdict":verdict(min(score,100)),
            "findings":findings,"dns":dns,"http":http,
            "disclaimer":"Heuristic only. No reputation provider verdict is implied."}

def authenticity_check(raw):
    result=scan_url(raw,fetch=False)
    host=result["host"]
    possible=[]
    for brand,domain in BRAND_DOMAINS.items():
        if brand in host and host != domain and not host.endswith("."+domain):
            possible.append({"brand":brand,"official_domain":domain})
    if possible:
        result["score"]=min(100,result["score"]+35)
        result["findings"].append("Nama merek muncul pada domain yang bukan domain resmi yang dikenal.")
    result["possible_brand_impersonation"]=possible
    result["verdict"]=verdict(result["score"])
    return result
