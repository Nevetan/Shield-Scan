"""
ShieldScan Backend — AI-powered website threat analyser
Runs on http://localhost:8000

Install:
    pip install fastapi uvicorn groq python-whois tldextract

Run:
    uvicorn main:app --reload --port 8000
"""

import re
import math
import json
import urllib.parse
from datetime import datetime, timezone
from typing import Optional

import tldextract
from groq import Groq
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

# ── Configure Groq ────────────────────────────────────────────────────────────
client = Groq(api_key="YOUR_API_KEY")  # <-- paste your key here

try:
    import whois as python_whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False

# ── App setup ─────────────────────────────────────────────────────────────────
app = FastAPI(title="ShieldScan API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Request / response models ─────────────────────────────────────────────────
class ScanRequest(BaseModel):
    url: str
    page_text: Optional[str] = ""
    page_title: Optional[str] = ""
    links: Optional[list[str]] = []

class Signal(BaseModel):
    message: str
    severity: str   # 'high' | 'medium' | 'low'

class ScanResponse(BaseModel):
    threat_level: str   # 'safe' | 'warning' | 'danger'
    risk_score: int     # 0–100 (higher = more dangerous)
    summary: str
    signals: list[Signal]
    has_ssl: bool
    domain_age_days: Optional[int]

# ── Feature extraction helpers ────────────────────────────────────────────────
SUSPICIOUS_KEYWORDS = [
    "verify your account", "update your payment", "suspended", "unusual activity",
    "click here to confirm", "enter your password", "win a prize", "you have been selected",
    "limited time offer", "act now", "your account will be closed", "congratulations",
    "free gift", "wire transfer", "western union", "gift card", "crypto payment",
    "nigerian", "inheritance", "lottery", "claim your reward", "urgent action required"
]

BRAND_IMPERSONATION = [
    "paypal", "amazon", "microsoft", "apple", "google", "facebook", "netflix",
    "bank of america", "chase", "wells fargo", "barclays", "hsbc", "lloyds",
    "natwest", "halifax", "santander", "ebay", "instagram", "whatsapp"
]

def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    length = len(s)
    return -sum((count/length) * math.log2(count/length) for count in freq.values())

def extract_url_features(url: str) -> dict:
    parsed   = urllib.parse.urlparse(url)
    ext      = tldextract.extract(url)
    hostname = parsed.netloc or ""
    path     = parsed.path or ""
    domain   = ext.domain or ""
    suffix   = ext.suffix or ""

    return {
        "has_ssl":                  url.startswith("https://"),
        "url_length":               len(url),
        "subdomain_count":          len(ext.subdomain.split(".")) if ext.subdomain else 0,
        "subdomain":                ext.subdomain,
        "domain":                   domain,
        "tld":                      suffix,
        "has_ip_address":           bool(re.match(r'\d+\.\d+\.\d+\.\d+', hostname)),
        "has_at_symbol":            "@" in url,
        "has_double_slash":         "//" in path,
        "has_hex_encoding":         bool(re.search(r'%[0-9a-fA-F]{2}', url)),
        "hyphen_count":             domain.count("-"),
        "digit_ratio":              sum(c.isdigit() for c in domain) / max(len(domain), 1),
        "domain_entropy":           round(shannon_entropy(domain), 2),
        "suspicious_tld":           suffix in {"xyz", "tk", "ml", "ga", "cf", "gq", "top", "click", "loan", "work", "icu"},
        "subdomain_impersonation":  any(brand in (ext.subdomain or "").lower() for brand in BRAND_IMPERSONATION),
        "domain_impersonation":     any(
            brand in domain.lower() and brand != domain.lower()
            for brand in BRAND_IMPERSONATION
        ),
        "path_length":              len(path),
        "query_count":              len(urllib.parse.parse_qs(parsed.query)),
    }

def extract_content_features(page_text: str, page_title: str, links: list[str]) -> dict:
    text_lower  = (page_text + " " + page_title).lower()
    kw_hits     = [kw for kw in SUSPICIOUS_KEYWORDS if kw in text_lower]
    brand_hits  = [b  for b  in BRAND_IMPERSONATION if b in text_lower]

    external_links = [l for l in links if l.startswith("http")]
    unique_domains = set(tldextract.extract(l).registered_domain for l in external_links)
    form_like      = any(w in text_lower for w in ["password", "credit card", "card number", "cvv", "ssn"])
    urgency        = any(w in text_lower for w in ["urgent", "immediately", "expires today", "last chance", "act now"])

    return {
        "suspicious_keyword_count": len(kw_hits),
        "suspicious_keywords":      kw_hits[:5],
        "brand_mentions":           brand_hits[:5],
        "external_link_count":      len(external_links),
        "unique_external_domains":  len(unique_domains),
        "has_form_fields":          form_like,
        "has_urgency_language":     urgency,
        "text_length":              len(page_text),
    }

def get_domain_age(url: str) -> Optional[int]:
    if not WHOIS_AVAILABLE:
        return None
    try:
        ext    = tldextract.extract(url)
        domain = f"{ext.domain}.{ext.suffix}"
        w      = python_whois.whois(domain)
        cd     = w.creation_date
        if isinstance(cd, list):
            cd = cd[0]
        if cd:
            if cd.tzinfo is None:
                cd = cd.replace(tzinfo=timezone.utc)
            return max((datetime.now(timezone.utc) - cd).days, 0)
    except Exception:
        pass
    return None

# ── Main analysis endpoint ────────────────────────────────────────────────────
@app.post("/analyse", response_model=ScanResponse)
async def analyse(req: ScanRequest):
    url_features     = extract_url_features(req.url)
    content_features = extract_content_features(req.page_text, req.page_title, req.links)
    domain_age       = get_domain_age(req.url)

    feature_summary = f"""
URL: {req.url}
Page title: {req.page_title or '(unavailable)'}

=== URL FEATURES ===
SSL (HTTPS): {url_features['has_ssl']}
URL length: {url_features['url_length']} chars
Domain: {url_features['domain']}.{url_features['tld']}
Subdomains: {url_features['subdomain_count']} ({url_features['subdomain'] or 'none'})
Has IP address instead of domain: {url_features['has_ip_address']}
Suspicious TLD: {url_features['suspicious_tld']}
Domain entropy (high=suspicious): {url_features['domain_entropy']}
Hyphens in domain: {url_features['hyphen_count']}
Digit ratio in domain: {url_features['digit_ratio']:.2f}
Has @ symbol in URL: {url_features['has_at_symbol']}
Hex encoding in URL: {url_features['has_hex_encoding']}
Brand impersonation in subdomain: {url_features['subdomain_impersonation']}
Brand impersonation in domain: {url_features['domain_impersonation']}

=== PAGE CONTENT FEATURES ===
Domain age (days): {domain_age if domain_age is not None else 'unknown'}
Suspicious keywords found: {content_features['suspicious_keyword_count']} → {content_features['suspicious_keywords']}
Brand names mentioned: {content_features['brand_mentions']}
External links: {content_features['external_link_count']} across {content_features['unique_external_domains']} domains
Contains password/card input fields: {content_features['has_form_fields']}
Uses urgency language: {content_features['has_urgency_language']}
Page text length: {content_features['text_length']} chars

=== PAGE TEXT EXCERPT ===
{(req.page_text or '')[:1500]}
"""

    prompt = f"""You are a cybersecurity threat analyst. Analyse the following website features and determine whether it is safe, suspicious, or dangerous.

{feature_summary}

Respond ONLY with a JSON object (no markdown, no explanation outside JSON) in exactly this format:
{{
  "threat_level": "safe" | "warning" | "danger",
  "risk_score": <integer 0-100>,
  "summary": "<2-3 sentence plain English explanation of your verdict, mentioning the specific reasons>",
  "signals": [
    {{"message": "<specific signal>", "severity": "high" | "medium" | "low"}},
    ...
  ]
}}

Rules:
- risk_score 0-30 = safe, 31-65 = warning, 66-100 = danger
- threat_level must match the score bracket
- Include 2-5 signals, each specific and actionable
- A signal severity 'low' means a positive/reassuring finding
- Be precise — mention domain names, keywords, or specific indicators found
- Do not include any text outside the JSON object
"""

    message = client.chat.completions.create(
        model="llama-3.3-70b-versatile",
        max_tokens=600,
        messages=[{"role": "user", "content": prompt}]
    )

    raw = message.choices[0].message.content.strip()

    # Strip any accidental markdown fences
    raw = re.sub(r'^```(?:json)?\s*', '', raw)
    raw = re.sub(r'\s*```$', '', raw)

    ai_result = json.loads(raw)

    return ScanResponse(
        threat_level    = ai_result["threat_level"],
        risk_score      = int(ai_result["risk_score"]),
        summary         = ai_result["summary"],
        signals         = [Signal(**s) for s in ai_result.get("signals", [])],
        has_ssl         = url_features["has_ssl"],
        domain_age_days = domain_age,
    )

@app.get("/health")
def health():
    return {"status": "ok", "whois": WHOIS_AVAILABLE}