from fastapi import APIRouter
import smtplib
import dns.resolver
from email_validator import validate_email, EmailNotValidError

router = APIRouter()

@router.get("/api/email")
def email_lookup(email: str):

    result = {
        "email": email,
        "valid": "False",
        "disposable": "Unknown",
        "free": "False",
        "mx": "False",
        "smtp": "Unknown"
    }

    # Syntax check
    try:
        validate_email(email)
        result["valid"] = "True"
    except EmailNotValidError:
        return result

    domain = email.split("@")[1].lower()

    # Free provider check
    free_domains = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com"}
    if domain in free_domains:
        result["free"] = "True"

    # Handle .edu.np emails
    if domain.endswith(".edu.np"):
        result["mx"] = "Unknown"       # You can also set True if you prefer
        result["smtp"] = "Skipped"
        return result  # Skip normal MX/SMTP checks

    # MX lookup
    try:
        mx_records = dns.resolver.resolve(domain, "MX")
        result["mx"] = "True"
        mx_host = str(mx_records[0].exchange)
    except Exception:
        return result

    # SMTP check (safe OSINT)
    try:
        server = smtplib.SMTP(mx_host, timeout=10)
        server.helo()
        server.mail("osint@analysis.local")
        code, _ = server.rcpt(email)
        server.quit()

        result["smtp"] = "True" if code == 250 else "False"

    except Exception:
        result["smtp"] = "Unknown"

    COMMON_PROVIDERS = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com"}

def looks_like_typo(domain):
    from difflib import get_close_matches
    return get_close_matches(domain, COMMON_PROVIDERS, cutoff=0.8)

    return result
