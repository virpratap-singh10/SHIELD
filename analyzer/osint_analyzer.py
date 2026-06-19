"""
osint_analyzer.py
─────────────────
Indian-focused OSINT triage from officer-provided text.

The module avoids pretending paid/private data is available. It extracts
actionable identifiers, normalizes Indian-specific signals, and returns
official lookup/reporting pivots that an officer can verify.
"""

import re
import shutil
import subprocess
import time
import os
from datetime import datetime, timezone
from typing import Any, Dict, List
from urllib.parse import parse_qs, quote_plus, urlencode, urlparse

import requests

from analyzer.pattern_extractor import extract_iocs


IFSC_RE = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")
PINCODE_RE = re.compile(r"(?<!\d)[1-9][0-9]{5}(?!\d)")
VEHICLE_RE = re.compile(r"\b[A-Z]{2}[ -]?\d{1,2}[ -]?[A-Z]{1,3}[ -]?\d{1,4}\b")
AADHAAR_RE = re.compile(r"(?<!\d)(?:\d{4}[\s-]?){2}\d{4}(?!\d)")
PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")

INDIA_STATE_PREFIX = {
    "11": "Delhi", "12": "Haryana", "13": "Haryana", "14": "Punjab", "15": "Punjab",
    "16": "Chandigarh", "17": "Himachal Pradesh", "18": "Jammu & Kashmir / Ladakh",
    "19": "Jammu & Kashmir / Ladakh", "20": "Uttar Pradesh", "21": "Uttar Pradesh",
    "22": "Uttar Pradesh", "23": "Uttar Pradesh", "24": "Uttar Pradesh",
    "25": "Uttar Pradesh", "26": "Uttar Pradesh", "27": "Uttar Pradesh",
    "28": "Uttar Pradesh", "30": "Rajasthan", "31": "Rajasthan", "32": "Rajasthan",
    "33": "Rajasthan", "34": "Rajasthan", "36": "Gujarat", "37": "Gujarat",
    "38": "Gujarat", "39": "Gujarat", "40": "Maharashtra", "41": "Maharashtra",
    "42": "Maharashtra", "43": "Maharashtra", "44": "Maharashtra",
    "45": "Madhya Pradesh", "46": "Madhya Pradesh", "47": "Madhya Pradesh",
    "48": "Madhya Pradesh", "49": "Chhattisgarh", "50": "Telangana",
    "51": "Andhra Pradesh", "52": "Andhra Pradesh", "53": "Andhra Pradesh",
    "56": "Karnataka", "57": "Karnataka", "58": "Karnataka", "59": "Karnataka",
    "60": "Tamil Nadu", "61": "Tamil Nadu", "62": "Tamil Nadu", "63": "Tamil Nadu",
    "64": "Tamil Nadu", "67": "Kerala", "68": "Kerala", "69": "Kerala",
    "70": "West Bengal", "71": "West Bengal", "72": "West Bengal",
    "73": "West Bengal", "74": "West Bengal", "75": "Odisha", "76": "Odisha",
    "77": "Odisha", "78": "Assam / North East", "79": "North East",
    "80": "Bihar", "81": "Bihar / Jharkhand", "82": "Bihar / Jharkhand",
    "83": "Bihar / Jharkhand", "84": "Bihar", "85": "Bihar",
}


def run_osint(text: str, serpapi_key: str = "") -> Dict[str, Any]:
    text = text or ""
    iocs = extract_iocs([text])
    entities: List[Dict[str, Any]] = []

    for ioc in iocs:
        if ioc["type"] in {"indian_phone", "intl_phone", "email", "upi_address", "generic_url", "ip_address", "telegram_token"}:
            entities.append(_entity_from_ioc(ioc))

    for ifsc in sorted(set(IFSC_RE.findall(text.upper()))):
        entities.append({
            "type": "ifsc",
            "label": "IFSC Code",
            "value": ifsc,
            "confidence": "pattern",
            "insights": [f"Bank code: {ifsc[:4]}", "Verify branch using RBI/official bank sources"],
            "links": [{"label": "RBI IFSC search", "url": "https://rbi.org.in/Scripts/IFSCMICRDetails.aspx"}],
        })

    for pin in sorted(set(PINCODE_RE.findall(text))):
        entities.append({
            "type": "pincode",
            "label": "Indian PIN Code",
            "value": pin,
            "confidence": "pattern",
            "insights": [f"Likely postal region: {INDIA_STATE_PREFIX.get(pin[:2], 'Unknown')}"],
            "links": [{"label": "India Post PIN search", "url": "https://www.indiapost.gov.in/vas/pages/findpincode.aspx"}],
        })

    for vehicle in sorted(set(VEHICLE_RE.findall(text.upper()))):
        entities.append({
            "type": "vehicle",
            "label": "Vehicle Registration Pattern",
            "value": vehicle,
            "confidence": "pattern",
            "insights": ["Verify only through authorized law-enforcement/RTO channels"],
            "links": [{"label": "Parivahan portal", "url": "https://parivahan.gov.in/"}],
        })

    sensitive_scan_text = text
    for ioc in iocs:
        if ioc["type"] in {"indian_phone", "intl_phone"}:
            sensitive_scan_text = sensitive_scan_text.replace(ioc["value"], " ")
            sensitive_scan_text = sensitive_scan_text.replace(re.sub(r"\D", "", ioc["value"]), " ")

    aadhaar_count = len(AADHAAR_RE.findall(sensitive_scan_text))
    pan_count = len(PAN_RE.findall(sensitive_scan_text.upper()))
    warnings = []
    if aadhaar_count:
        warnings.append(f"{aadhaar_count} Aadhaar-like number(s) detected; mask before sharing outside authorized workflow.")
    if pan_count:
        warnings.append(f"{pan_count} PAN-like identifier(s) detected; handle as sensitive personal data.")

    pivots = _build_pivots(entities)
    web_results = run_live_web_search(text, entities, serpapi_key=serpapi_key)
    return {
        "status": "ok",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "entity_count": len(entities),
            "high_value_count": sum(1 for e in entities if e["type"] in {"upi_address", "telegram_token", "ifsc", "indian_phone"}),
            "web_result_count": sum(len(group.get("results", [])) for group in web_results),
            "warnings": warnings,
        },
        "entities": entities,
        "web_results": web_results,
        "pivots": pivots,
        "recommended_actions": _recommended_actions(entities, warnings),
    }


def run_live_web_search(text: str, entities: List[Dict[str, Any]], max_queries: int = 5, per_query: int = 6, serpapi_key: str = "") -> List[Dict[str, Any]]:
    queries = _build_search_queries(text, entities)[:max_queries]
    groups = []
    scrape_enabled = os.environ.get("OSINT_LIVE_GOOGLE_SCRAPE", "").lower() in {"1", "true", "yes"}
    serpapi_key = serpapi_key or os.environ.get("SERPAPI_API_KEY", "")
    for query in queries:
        group = {
            "query": query,
            "provider": "google_links",
            "results": [],
            "search_url": f"https://www.google.com/search?q={quote_plus(query)}",
            "ai_mode_url": f"https://www.google.com/search?udm=50&q={quote_plus(query)}",
        }
        if serpapi_key:
            try:
                group["provider"] = "serpapi_google"
                group["results"] = _serpapi_google_search(query, per_query, serpapi_key)
            except Exception as exc:
                group["error"] = f"SerpAPI Google search failed: {type(exc).__name__}: {exc}"
        if not group["results"] and scrape_enabled:
            try:
                group["provider"] = "google_scrape"
                group["results"] = _google_search(query, per_query)
            except Exception as exc:
                group["error"] = f"Google scraping unavailable or blocked: {type(exc).__name__}: {exc}"
        if not group["results"]:
            try:
                group["provider"] = "duckduckgo_html"
                group["results"] = _duckduckgo_html_search(query, per_query)
                group.pop("error", None)
            except Exception as exc:
                group["error"] = group.get("error") or f"Search unavailable: {type(exc).__name__}: {exc}"
        groups.append(group)
        time.sleep(0.2)
    return groups


def _serpapi_google_search(query: str, limit: int, api_key: str) -> List[Dict[str, str]]:
    resp = requests.get(
        "https://serpapi.com/search.json",
        params={"engine": "google", "q": query, "google_domain": "google.co.in", "gl": "in", "hl": "en", "num": limit, "api_key": api_key},
        timeout=(5, 20),
    )
    resp.raise_for_status()
    payload = resp.json()
    results = []
    for item in (payload.get("organic_results") or [])[:limit]:
        url = item.get("link") or ""
        if not url:
            continue
        results.append({
            "title": item.get("title") or _domain(url),
            "url": url,
            "snippet": item.get("snippet") or "",
            "source": item.get("source") or _domain(url),
        })
    if not results and payload.get("error"):
        raise RuntimeError(payload["error"])
    return _dedupe_results(results)


def _duckduckgo_html_search(query: str, limit: int) -> List[Dict[str, str]]:
    from bs4 import BeautifulSoup

    curl = shutil.which("curl")
    if not curl:
        raise RuntimeError("curl is not available for DuckDuckGo fetch")
    url = f"https://html.duckduckgo.com/html/?q={quote_plus(query)}&kl=in-en"
    proc = subprocess.run(
        [curl, "-L", "-sS", "--connect-timeout", "2", "--max-time", "8", "-A", "Mozilla/5.0 (compatible; OSINT triage)", url],
        capture_output=True,
        text=True,
        timeout=10,
    )
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or f"curl exited {proc.returncode}")[:240])
    soup = BeautifulSoup(proc.stdout, "html.parser")
    results = []
    for block in soup.select(".result"):
        link = block.select_one(".result__a")
        if not link:
            continue
        href = link.get("href", "")
        snippet = block.select_one(".result__snippet")
        results.append({
            "title": link.get_text(" ", strip=True),
            "url": href,
            "snippet": snippet.get_text(" ", strip=True) if snippet else "",
            "source": _domain(href),
        })
        if len(results) >= limit:
            break
    if not results:
        raise RuntimeError("DuckDuckGo returned no parseable result links")
    return _dedupe_results(results)


def _build_search_queries(text: str, entities: List[Dict[str, Any]]) -> List[str]:
    queries = []
    seen = set()

    def add(query: str) -> None:
        query = re.sub(r"\s+", " ", query).strip()
        if query and query.lower() not in seen:
            seen.add(query.lower())
            queries.append(query)

    priority = {
        "upi_address": ["\"{value}\"", "\"{value}\" fraud", "\"{value}\" scam India"],
        "indian_phone": ["\"{value}\"", "\"{value}\" cybercrime", "\"{last10}\" fraud"],
        "intl_phone": ["\"{value}\"", "\"{last10}\" scam"],
        "email": ["\"{value}\"", "\"{value}\" complaint", "\"{domain}\" \"{local}\""],
        "generic_url": ["\"{value}\"", "site:urlscan.io \"{domain}\"", "\"{domain}\" phishing"],
        "ip_address": ["\"{host}\" abuse", "\"{host}\" malware", "\"{host}\" India"],
        "telegram_token": ["\"{value}\""],
        "ifsc": ["\"{value}\" bank branch"],
        "vehicle": ["\"{value}\""],
    }

    for entity in entities:
        typ = entity.get("type")
        value = str(entity.get("value", "")).strip()
        if not value:
            continue
        host = value.split(":")[0]
        if typ == "generic_url":
            parsed = urlparse(value if "://" in value else f"https://{value}")
            host = parsed.netloc or parsed.path.split("/")[0]
        local = value.split("@")[0] if "@" in value else value
        domain = value.split("@")[-1] if "@" in value else host
        last10 = re.sub(r"\D", "", value)[-10:]
        for template in priority.get(typ, ["\"{value}\""]):
            add(template.format(value=value, host=host, domain=domain, local=local, last10=last10))

    # Add a cautious free-text query if the input looks like a name/business and not just raw identifiers.
    cleaned = re.sub(r"https?://\S+|www\.\S+|\b\d{6,}\b|\S+@\S+", " ", text)
    words = re.findall(r"[A-Za-z][A-Za-z0-9&.'-]{2,}", cleaned)
    if 2 <= len(words) <= 12:
        phrase = " ".join(words[:8])
        add(f"\"{phrase}\"")
        add(f"\"{phrase}\" India")
        add(f"\"{phrase}\" profile OR linkedin OR instagram OR facebook")
        add(f"\"{phrase}\" fraud OR complaint OR cyber")
    return queries


def _google_search(query: str, limit: int) -> List[Dict[str, str]]:
    return _google_html_search(query, limit, endpoint="https://www.google.com/search")


def _google_html_search(query: str, limit: int, endpoint: str = "https://www.google.com/search") -> List[Dict[str, str]]:
    from bs4 import BeautifulSoup

    results = []
    curl = shutil.which("curl")
    if not curl:
        raise RuntimeError("curl is not available for bounded Google fetch")
    url = f"{endpoint}?{urlencode({'q': query, 'num': str(limit), 'hl': 'en', 'gl': 'in', 'safe': 'active'})}"
    proc = subprocess.run(
        [curl, "-L", "-sS", "--connect-timeout", "2", "--max-time", "5", "-A", "Mozilla/5.0 (compatible; OSINT triage)", url],
        capture_output=True,
        text=True,
        timeout=6,
    )
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or f"curl exited {proc.returncode}")[:240])
    soup = BeautifulSoup(proc.stdout, "html.parser")
    blocks = soup.select("div.g") or soup.select("div:has(a[href])")
    for block in blocks:
        link = block.select_one("a[href]")
        if not link:
            continue
        url = _normalize_google_href(link.get("href", ""))
        if not url.startswith("http"):
            continue
        if "google." in _domain(url):
            continue
        title_node = block.select_one("h3")
        snippet_node = block.select_one(".VwiC3b, .IsZvec, span")
        results.append({
            "title": title_node.get_text(" ", strip=True) if title_node else _domain(url),
            "url": url,
            "snippet": snippet_node.get_text(" ", strip=True) if snippet_node else "",
            "source": _domain(url),
        })
        if len(results) >= limit:
            break
    deduped = _dedupe_results(results)[:limit]
    if not deduped:
        raise RuntimeError("Google returned no parseable result links")
    return deduped


def _normalize_google_href(href: str) -> str:
    if href.startswith("/url?"):
        parsed = urlparse(href)
        target = parse_qs(parsed.query).get("q", [""])[0]
        return target
    return href


def _title_from_url(url: str) -> str:
    try:
        resp = requests.get(url, timeout=4, headers={"User-Agent": "Mozilla/5.0 OSINT triage"})
        if not resp.ok:
            return _domain(url)
        match = re.search(r"<title[^>]*>(.*?)</title>", resp.text, re.I | re.S)
        if match:
            return re.sub(r"\s+", " ", match.group(1)).strip()[:160]
    except Exception:
        pass
    return _domain(url)


def _domain(url: str) -> str:
    parsed = urlparse(url)
    return parsed.netloc.lower().removeprefix("www.") or url[:60]


def _dedupe_results(results: List[Dict[str, str]]) -> List[Dict[str, str]]:
    deduped = []
    seen = set()
    for result in results:
        url = result.get("url", "")
        if url and url not in seen:
            seen.add(url)
            deduped.append(result)
    return deduped


def _entity_from_ioc(ioc: Dict[str, Any]) -> Dict[str, Any]:
    value = ioc["value"]
    typ = ioc["type"]
    entity = {
        "type": typ,
        "label": ioc["label"],
        "value": value,
        "confidence": "pattern",
        "insights": [],
        "links": [],
    }
    if typ == "indian_phone":
        entity["insights"].append("Indian mobile-format number; verify subscriber details only via authorized provider request.")
        entity["links"].append({"label": "Sanchar Saathi", "url": "https://sancharsaathi.gov.in/"})
    elif typ == "upi_address":
        handle = value.split("@")[-1].lower()
        entity["insights"].append(f"UPI handle/provider suffix: {handle}")
        entity["links"].append({"label": "NPCI UPI safety", "url": "https://www.npci.org.in/what-we-do/upi/upi-safety-awareness"})
    elif typ == "email":
        domain = value.split("@")[-1].lower()
        entity["insights"].append(f"Email domain: {domain}")
        entity["links"].append({"label": "MXToolbox domain lookup", "url": f"https://mxtoolbox.com/SuperTool.aspx?action=mx%3a{domain}"})
    elif typ == "generic_url":
        entity["links"].append({"label": "URLScan search", "url": f"https://urlscan.io/search/#{value}"})
    elif typ == "ip_address":
        entity["links"].append({"label": "AbuseIPDB lookup", "url": f"https://www.abuseipdb.com/check/{value.split(':')[0]}"})
    elif typ == "telegram_token":
        entity["insights"].append("Telegram bot token pattern; query through existing Telegram intelligence panel if recovered from malware.")
    return entity


def _build_pivots(entities: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    pivots = [
        {"label": "National Cybercrime Portal", "url": "https://cybercrime.gov.in/"},
        {"label": "CERT-In", "url": "https://www.cert-in.org.in/"},
    ]
    if any(e["type"] == "upi_address" for e in entities):
        pivots.append({"label": "NPCI / bank dispute reference", "url": "https://www.npci.org.in/"})
    if any(e["type"] == "indian_phone" for e in entities):
        pivots.append({"label": "Sanchar Saathi", "url": "https://sancharsaathi.gov.in/"})
    if any(e["type"] in {"generic_url", "ip_address"} for e in entities):
        pivots.append({"label": "Indian Cyber Crime Coordination Centre", "url": "https://i4c.mha.gov.in/"})
    return pivots


def _recommended_actions(entities: List[Dict[str, Any]], warnings: List[str]) -> List[str]:
    actions = ["Preserve source text/screenshots and note acquisition time."]
    if any(e["type"] == "upi_address" for e in entities):
        actions.append("Request bank/NPCI transaction trail through authorized process; include UPI VPA and timestamp.")
    if any(e["type"] == "indian_phone" for e in entities):
        actions.append("Send subscriber/CDR preservation request through authorized telecom channel.")
    if any(e["type"] in {"generic_url", "ip_address"} for e in entities):
        actions.append("Preserve URL/IP evidence and request hosting/registrar logs if legally authorized.")
    if warnings:
        actions.append("Mask Aadhaar/PAN-like identifiers in shared reports unless legally required.")
    return actions
