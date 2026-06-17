"""
pattern_extractor.py
────────────────────
RegEx-based Indicator of Compromise (IOC) scanner.
Scans a list of strings extracted from a decompiled APK for:
  • Indian & international phone numbers
  • Firebase Realtime DB / Firestore URLs
  • Telegram Bot API tokens
  • Google API keys
  • Generic HTTP/S C2 endpoints
  • SMS-forwarding target indicators
"""

import re
from typing import List, Dict, Any

# ── Compiled RegEx patterns ──────────────────────────────────────────────────

PATTERNS: Dict[str, re.Pattern] = {
    "telegram_token": re.compile(
        r'\b(\d{8,12}:AA[A-Za-z0-9_\-]{33,35})\b'
    ),
    "telegram_api_url": re.compile(
        r'https?://api\.telegram\.org/bot[^\s\'"&]+'
    ),
    "firebase_rtdb": re.compile(
        r'https?://[\w\-]+\.firebaseio\.com[^\s\'"]*'
    ),
    "firebase_storage": re.compile(
        r'gs://[\w\-]+\.appspot\.com[^\s\'"]*'
    ),
    "firebase_project": re.compile(
        r'[\w\-]{4,30}\.firebaseapp\.com'
    ),
    "google_api_key": re.compile(
        r'\bAIza[0-9A-Za-z\-_]{35}\b'
    ),
    "indian_phone": re.compile(
        r'(?<!\d)(?:\+91[\s\-]?)?[6-9]\d{9}(?!\d)'
    ),
    "intl_phone": re.compile(
        r'(?<!\d)\+(?!91)\d{1,3}[\s\-]?\d{6,12}(?!\d)'
    ),
    "generic_url": re.compile(
        r'https?://(?!(?:schemas\.android|www\.w3|apache\.org|google\.com/images|'
        r'play\.google|goo\.gl|android\.com|googleapis\.com/auth|'
        r'ns\.adobe|xmlpull\.org))[^\s\'"<>{}\[\]]{8,}'
    ),
    "ip_address": re.compile(
        r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b'
        r'(?::\d{2,5})?'
    ),
    "whatsapp_forward": re.compile(
        r'wa\.me/(\d{10,13})'
    ),
    "smsto_scheme": re.compile(
        r'smsto:(\+?\d{7,15})'
    ),
    "email": re.compile(
        r'\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b'
    ),
    "discord_webhook": re.compile(
        r'https?://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]+'
    ),
    "ngrok_tunnel": re.compile(
        r'\b[\w\-]+\.ngrok\-free\.app\b|\b[\w\-]+\.ngrok\.io\b'
    ),
    "upi_address": re.compile(
        r'\b[a-zA-Z0-9.\-_]{2,49}@(okaxis|okhdfcbank|okicici|oksbi|ybl|ibl|axl|paytm|upi|apl|rapl|wapl|barodampay|ikwik|fbl|idbi|indianbank|cnrb|unionbank|pnb|hsbc|yesbank|kotak|waaxis|wasbi|wahdfc|waicici|airtel|postbank|jupiter|axisbank|hdfcbank|icici|sbi|federal|idfcbank)\b',
        re.IGNORECASE
    ),
    "github_raw": re.compile(
        r'https?://(?:raw\.githubusercontent\.com|github\.com)/[^\s\'"&]+/raw/[^\s\'"&]+'
    ),
    "pastebin_raw": re.compile(
        r'https?://pastebin\.com/raw/[A-Za-z0-9]+'
    ),
    "crypto_wallet": re.compile(
        r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b|\b0x[a-fA-F0-9]{40}\b|\bT[A-Za-z1-9]{33}\b'
    ),
}

# ── Severity mapping ─────────────────────────────────────────────────────────

SEVERITY: Dict[str, str] = {
    "telegram_token":    "CRITICAL",
    "telegram_api_url":  "HIGH",
    "firebase_rtdb":     "HIGH",
    "firebase_storage":  "MEDIUM",
    "firebase_project":  "MEDIUM",
    "google_api_key":    "HIGH",
    "indian_phone":      "HIGH",
    "intl_phone":        "MEDIUM",
    "generic_url":       "LOW",
    "ip_address":        "HIGH",
    "whatsapp_forward":  "HIGH",
    "smsto_scheme":      "HIGH",
    "email":             "MEDIUM",
    "discord_webhook":   "CRITICAL",
    "ngrok_tunnel":      "HIGH",
    "upi_address":       "HIGH",
    "github_raw":        "HIGH",
    "pastebin_raw":      "HIGH",
    "crypto_wallet":     "HIGH",
}

LABEL: Dict[str, str] = {
    "telegram_token":    "Telegram Bot Token",
    "telegram_api_url":  "Telegram API Endpoint",
    "firebase_rtdb":     "Firebase Realtime DB URL",
    "firebase_storage":  "Firebase Storage Bucket",
    "firebase_project":  "Firebase Project Domain",
    "google_api_key":    "Google API Key",
    "indian_phone":      "Indian Phone Number",
    "intl_phone":        "International Phone Number",
    "generic_url":       "C2 / Remote Endpoint",
    "ip_address":        "Hardcoded IP Address",
    "whatsapp_forward":  "WhatsApp Forward Target",
    "smsto_scheme":      "SMS-To Scheme Target",
    "email":             "Email Address",
    "discord_webhook":   "Discord Webhook URL",
    "ngrok_tunnel":      "Ngrok C2 Tunnel",
    "upi_address":       "UPI Virtual Payment Address",
    "github_raw":        "GitHub Raw Payload Link",
    "pastebin_raw":      "Pastebin Raw Link",
    "crypto_wallet":     "Crypto Wallet Address",
}


def extract_iocs(strings: List[str]) -> List[Dict[str, Any]]:
    """
    Scan a list of strings and return a deduplicated list of IOC dicts.

    Each dict:
        {
          "type":     str   — pattern key,
          "label":    str   — human readable label,
          "value":    str   — matched string,
          "severity": str   — CRITICAL / HIGH / MEDIUM / LOW,
          "context":  str   — the surrounding string (first 120 chars)
        }
    """
    seen: set = set()
    results: List[Dict[str, Any]] = []

    for raw in strings:
        if not raw or len(raw) > 2048:
            continue
        text = raw.strip()

        for ioc_type, pattern in PATTERNS.items():
            for match in pattern.finditer(text):
                value = match.group(0)
                # For telegram token, capture group 1 (clean token)
                if ioc_type == "telegram_token" and match.lastindex:
                    value = match.group(1)

                # Post-filtering to guarantee 100% sure categorization
                if ioc_type == "indian_phone":
                    # Require at least 4 unique digits to filter out dummy repeating numbers like 9999999999
                    if len(set(value.replace("+", "").replace("-", "").strip())) < 4:
                        continue

                    # If it's a raw 10-digit number without +91 prefix, require phone context matching whole words
                    is_prefixed = value.startswith("+91")
                    if not is_prefixed:
                        context_lower = text.lower()
                        # Use word boundary search for phone keywords to prevent false positives like 'intel', 'locally', 'dismiss'
                        phone_keywords_re = re.compile(r'\b(phone|mobile|tel|sms|otp|call|contact|whatsapp|vpa)\b')
                        if not phone_keywords_re.search(context_lower):
                            continue

                elif ioc_type == "intl_phone":
                    # Require at least 4 unique digits
                    digits_only = value.replace("+", "").replace("-", "").strip()
                    if len(set(digits_only)) < 4:
                        continue
                    # Ignore floats/versions (e.g. +1.0)
                    if "." in value:
                        continue
                    # Check for context keywords to guarantee 100% sure categorization
                    context_lower = text.lower()
                    phone_keywords_re = re.compile(r'\b(phone|mobile|tel|sms|otp|call|contact|whatsapp)\b')
                    if not phone_keywords_re.search(context_lower):
                        continue

                elif ioc_type == "generic_url":
                    # Check whitelisted domains to prevent standard links from being flagged
                    url_lower = value.lower()
                    host = url_lower.replace("https://", "").replace("http://", "").split("/")[0].split("?")[0].split(":")[0]
                    whitelist_suffixes = (
                        # Google & Android ecosystem
                        ".google.com", ".googleapis.com", ".gstatic.com", ".googletagmanager.com",
                        ".googleadservices.com", ".doubleclick.net", ".android.com", "android.com",
                        "google.com", "w3.org", "xml.org", "xmlpull.org", "apache.org",
                        # Kotlin / JetBrains / build tools
                        ".kotlinlang.org", ".kotlin.org", ".jetbrains.com", ".gradle.org", ".maven.org",
                        # GitHub / code hosting
                        ".github.com", "github.com", ".github.io", ".githubusercontent.com",
                        # Firebase / analytics
                        ".crashlytics.com", ".firebaseio.com", ".appspot.com", ".firebaseapp.com", ".firebase.com",
                        # Social media platforms
                        ".facebook.com", ".facebook.net", ".twitter.com", ".x.com",
                        ".instagram.com", ".youtube.com", ".ytimg.com", ".tiktok.com",
                        ".linkedin.com", ".snapchat.com", ".pinterest.com", ".reddit.com",
                        # Analytics / attribution / crash SDKs
                        ".amplitude.com", ".mixpanel.com", ".adjust.com", ".adjust.net",
                        ".appsflyer.com", ".branch.io", ".segment.com", ".segment.io",
                        ".sentry.io", ".bugsnag.com", ".datadog.com", ".newrelic.com",
                        # Ads / monetisation SDKs
                        ".unity3d.com", ".unity.com", ".admob.com", ".mopub.com",
                        ".applovin.com", ".ironsrc.com", ".vungle.com",
                        # CDN / cloud infrastructure
                        ".cloudflare.com", ".cloudflare.net", ".unpkg.com", ".cdnjs.com",
                        ".jsdelivr.net", ".fastly.net", ".akamaized.net", ".akamai.net",
                        ".amazonaws.com", ".azure.com", ".azure.net", ".azureedge.net",
                        # Certificate / PKI authorities
                        ".digicert.com", ".comodoca.com", ".letsencrypt.org", ".globalsign.com",
                        ".sectigo.com", ".verisign.com", ".entrust.net", ".identrust.com",
                        # Auth / identity providers
                        ".okta.com", ".auth0.com", ".onelogin.com",
                        # Payments
                        ".stripe.com", ".braintreegateway.com", ".paypal.com", ".razorpay.com",
                        ".paytm.com", ".phonepe.com",
                        # Popular app service domains
                        ".spotify.com", ".netflix.com", ".amazon.com",
                        ".uber.com", ".swiggy.com", ".zomato.com",
                        ".flipkart.com", ".myntra.com", ".nykaa.com",
                        ".whatsapp.com", ".whatsapp.net", ".telegram.org",
                        ".airbnb.com", ".booking.com", ".makemytrip.com",
                        # OS vendors
                        ".apple.com", ".microsoft.com", "microsoft.com", "apple.com",
                        # Schema / protocol namespaces
                        "schemas.android.com", "schemas.xmlsoap.org",
                    )
                    if any(host == s.lstrip('.') or host.endswith(s) for s in whitelist_suffixes):
                        continue

                elif ioc_type == "ip_address":
                    ip_part = value.split(":")[0]
                    if ip_part in ("0.0.0.0", "127.0.0.1", "255.255.255.255"):
                        continue
                    if ip_part.startswith("192.168.") or ip_part.startswith("10."):
                        continue
                    if ip_part.startswith("172."):
                        try:
                            second_octet = int(ip_part.split(".")[1])
                            if 16 <= second_octet <= 31:
                                continue
                        except Exception:
                            pass

                elif ioc_type == "email":
                    val_lower = value.lower()
                    domain = val_lower.split("@")[-1] if "@" in val_lower else ""
                    username = val_lower.split("@")[0] if "@" in val_lower else ""

                    # Check minimum length to filter out small garbage matches like a@b.cd
                    if len(username) < 3 or len(domain) < 4:
                        continue

                    # Domain must contain a dot and a valid TLD ending
                    if "." not in domain:
                        continue
                    tld = domain.split(".")[-1]
                    if not tld.isalpha() or len(tld) < 2 or len(tld) > 6:
                        continue

                    # Domain and username must only contain valid characters
                    if not all(c.isalnum() or c in ".-" for c in domain):
                        continue
                    if not all(c.isalnum() or c in "._%+-:" for c in username):
                        continue
                    if ":" in username or "/" in username or "\\" in username or "<" in username or ">" in username:
                        continue

                    # Skip common false positives from android development, resource categories, and namespace schemes
                    suspicious_domains = {
                        "style", "dimen", "drawable", "layout", "string", "color", "anim", 
                        "mipmap", "attr", "xml", "id", "bool", "integer", "array", "menu",
                        "holder", "bind", "view", "fragment", "activity", "service", "receiver",
                        "provider", "manifest", "theme", "styleable", "aar", "jar", "so", "dex", "class"
                    }
                    if domain in suspicious_domains or tld in suspicious_domains:
                        continue

                    # Filter out standard development/placeholder email domains
                    placeholder_domains = {
                        "example.com", "test.com", "email.com", "domain.com", "yourdomain.com",
                        "mail.com", "temp.com", "company.com", "mycompany.com"
                    }
                    if domain in placeholder_domains:
                        continue

                    # Validate domain suffix matches common, real TLDs
                    valid_tld_suffixes = (
                        ".com", ".net", ".org", ".edu", ".gov", ".in", ".co.in", ".co", ".io", ".me", 
                        ".ru", ".cc", ".tv", ".app", ".dev", ".tech", ".uk", ".us", ".ca", ".de", ".fr", 
                        ".jp", ".cn", ".br", ".it", ".es", ".nl"
                    )
                    if not any(domain.endswith(sfx) for sfx in valid_tld_suffixes):
                        continue

                dedup_key = f"{ioc_type}::{value}"
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)

                results.append({
                    "type":     ioc_type,
                    "label":    LABEL[ioc_type],
                    "value":    value,
                    "severity": SEVERITY[ioc_type],
                    "context":  text[:200] if len(text) > len(value) else value,
                })

    # Sort: CRITICAL → HIGH → MEDIUM → LOW
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    results.sort(key=lambda x: order.get(x["severity"], 4))
    return results
