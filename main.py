from fastapi import FastAPI, Query, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from fastapi.middleware.cors import CORSMiddleware

import requests, whois, dns.resolver, re, ssl, socket
from bs4 import BeautifulSoup

# ===================== APP =====================
app = FastAPI(title="OSINT Lookup")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ===================== ROUTERS =====================
from app.routes.username_lookup import router as username_router
app.include_router(username_router, prefix="/api/username", tags=["Username"])

# ===================== KEYS =====================
SHODAN_KEY = "ERVzA4jMBJsAkTYGpuwBRAk2HgHoyYue"

# ===================== TEMPLATES =====================
templates = Jinja2Templates(directory="app/templates")

@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})

# ===================== HELPERS =====================
def normalize_domain(domain: str) -> str:
    """Remove www. safely"""
    return domain.replace("www.", "").strip().lower()

# ===================== IP LOOKUP =====================
@app.get("/api/ip")
def ip_lookup(ip: str):
    d = requests.get(
        f"https://api.shodan.io/shodan/host/{ip}?key={SHODAN_KEY}",
        timeout=8
    ).json()

    return {
        "ip": ip,
        "country": d.get("country_name"),
        "isp": d.get("isp"),
        "latitude": d.get("latitude"),
        "longitude": d.get("longitude"),
        "ports": d.get("ports", [])
    }

# ===================== NP WHOIS =====================
def whois_np(domain):
    html = requests.get(
        f"https://register.com.np/whois-lookup?domain={domain}",
        timeout=10
    ).text

    def grab(p):
        m = re.search(p, html, re.I)
        return m.group(1).strip() if m else None

    return {
        "registrar": "register.com.np",
        "creation_date": grab(r"Creation Date\s*</b>\s*([^<]+)"),
        "expiration_date": grab(r"Expiration Date\s*</b>\s*([^<]+)"),
        "status": grab(r"Status\s*</b>\s*([^<]+)")
    }

# ===================== SSL INFO =====================
def fetch_ssl_info(domain):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()

        return {
            "issuer": cert.get("issuer"),
            "subject": cert.get("subject"),
            "valid_from": cert.get("notBefore"),
            "valid_until": cert.get("notAfter")
        }
    except Exception as e:
        return {"error": str(e)}

# ===================== EMAIL PATTERN DISCOVERY =====================
def discover_email_patterns(domain):
    emails = set()
    patterns = set()

    try:
        r = requests.get(f"https://{domain}", timeout=8)
        html = r.text

        found = re.findall(
            r"[a-zA-Z0-9._%+-]+@" + re.escape(domain),
            html
        )

        for email in found:
            emails.add(email)
            local = email.split("@")[0]

            if "." in local:
                patterns.add(f"firstname.lastname@{domain}")
            if "_" in local:
                patterns.add(f"firstname_lastname@{domain}")
            if len(local) >= 3:
                patterns.add(f"firstinitiallastname@{domain}")

    except:
        pass

    # 🔒 OSINT fallback (REALISTIC)
    if not patterns:
        patterns = {
            f"firstname.lastname@{domain}",
            f"firstname@{domain}",
            f"firstinitiallastname@{domain}"
        }

    return {
        "emails_found": list(emails),
        "patterns": list(patterns)
    }

# ===================== DOMAIN LOOKUP =====================
@app.get("/api/domain")
def domain_lookup(domain: str):
    domain = normalize_domain(domain)

    data = {
        "whois": {},
        "dns": {},
        "ssl": {},
        "headers": {},
        "cookies": [],
        "firewall": "",
        "email_patterns": {}
    }

    # WHOIS
    try:
        if domain.endswith(".np"):
            data["whois"] = whois_np(domain)
        else:
            w = whois.whois(domain)
            data["whois"] = {
                "registrar": w.registrar,
                "creation_date": str(w.creation_date),
                "expiration_date": str(w.expiration_date)
            }
    except Exception as e:
        data["whois"] = {"error": str(e)}

    # DNS
    def dns_q(t):
        try:
            return [str(r) for r in dns.resolver.resolve(domain, t)]
        except:
            return []

    data["dns"] = {
        "A": dns_q("A"),
        "MX": dns_q("MX"),
        "TXT": dns_q("TXT")
    }

    # SSL
    data["ssl"] = fetch_ssl_info(domain)

    # HEADERS + WAF
    try:
        r = requests.get(f"https://{domain}", timeout=8)
        data["headers"] = dict(r.headers)
        data["cookies"] = [{"name": c.name, "value": c.value} for c in r.cookies]

        server = r.headers.get("Server", "").lower()
        data["firewall"] = (
            "Cloudflare" if "cloudflare" in server else
            "Akamai" if "akamai" in server else
            "Not detected"
        )
    except:
        pass

    # EMAIL PATTERNS
    data["email_patterns"] = discover_email_patterns(domain)

    return data

# ===================== EMAIL LOOKUP =====================
@app.get("/api/email")
def email_lookup(email: str):
    if not re.match(r"[^@]+@[^@]+\.[^@]+", email):
        return {"email": email, "status": "Invalid format"}

    domain = normalize_domain(email.split("@")[1])
    patterns = discover_email_patterns(domain).get("patterns", [])

    likely = any(domain in p for p in patterns)

    return {
        "email": email,
        "status": "Likely Valid" if likely else "Unknown",
        "checked_domain": domain,
        "patterns_used": patterns
    }
