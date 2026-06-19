"""
VirusTotal-backed malware analysis adapter.

This replaces local heuristic scoring with a reputation/sandbox provider that
supports arbitrary file types through hash lookup, upload, multi-engine static
analysis, and sandbox behaviour relationships when VirusTotal has them.
"""

import hashlib
import os
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests


VT_BASE = "https://www.virustotal.com/api/v3"
SMALL_UPLOAD_LIMIT = 32 * 1024 * 1024


class VirusTotalError(Exception):
    pass


def analyze_with_virustotal(path: str, filename: str, api_key: str, poll_seconds: int = 60) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    if not api_key:
        return None, "VirusTotal API key is required. Enter it in the analyzer panel or set VIRUSTOTAL_API_KEY."

    client = VirusTotalClient(api_key)
    file_info = _file_info(path, filename)
    sha256 = file_info["hashes"]["sha256"]
    stages = ["virustotal_hash_lookup"]

    report = client.get_file(sha256)
    if report is None:
        stages.append("virustotal_file_upload")
        analysis_id = client.upload_file(path, filename)
        stages.append("virustotal_analysis_poll")
        client.wait_for_analysis(analysis_id, poll_seconds=poll_seconds)
        report = client.get_file(sha256)

    if report is None:
        return None, "VirusTotal accepted the file but no report is available yet. Try again in a few minutes."

    attributes = report.get("data", {}).get("attributes", {}) or {}
    behaviours = client.get_behaviours(sha256)
    relationships = client.get_relationship_iocs(sha256)

    if attributes.get("last_analysis_stats"):
        stages.append("virustotal_static_multiscan")
    if behaviours or attributes.get("sandbox_verdicts"):
        stages.append("virustotal_dynamic_sandbox")

    result = _build_result(file_info, attributes, behaviours, relationships, stages)
    return result, None


class VirusTotalClient:
    def __init__(self, api_key: str):
        self.session = requests.Session()
        self.session.headers.update({"x-apikey": api_key.strip()})

    def get_file(self, sha256: str) -> Optional[Dict[str, Any]]:
        resp = self.session.get(f"{VT_BASE}/files/{sha256}", timeout=(5, 20))
        if resp.status_code == 404:
            return None
        self._raise(resp)
        return resp.json()

    def upload_file(self, path: str, filename: str) -> str:
        upload_url = f"{VT_BASE}/files"
        if os.path.getsize(path) > SMALL_UPLOAD_LIMIT:
            resp = self.session.get(f"{VT_BASE}/files/upload_url", timeout=(5, 20))
            self._raise(resp)
            upload_url = resp.json()["data"]

        with open(path, "rb") as handle:
            resp = self.session.post(upload_url, files={"file": (filename, handle)}, timeout=(10, 120))
        self._raise(resp)
        analysis_id = resp.json().get("data", {}).get("id")
        if not analysis_id:
            raise VirusTotalError("VirusTotal upload response did not include an analysis id.")
        return analysis_id

    def wait_for_analysis(self, analysis_id: str, poll_seconds: int = 60) -> Dict[str, Any]:
        deadline = time.time() + poll_seconds
        last_payload: Dict[str, Any] = {}
        while time.time() < deadline:
            resp = self.session.get(f"{VT_BASE}/analyses/{analysis_id}", timeout=(5, 20))
            self._raise(resp)
            last_payload = resp.json()
            status = last_payload.get("data", {}).get("attributes", {}).get("status")
            if status == "completed":
                return last_payload
            time.sleep(4)
        return last_payload

    def get_behaviours(self, sha256: str) -> List[Dict[str, Any]]:
        resp = self.session.get(f"{VT_BASE}/files/{sha256}/behaviours", timeout=(5, 20))
        if resp.status_code in {400, 403, 404}:
            return []
        self._raise(resp)
        return resp.json().get("data", []) or []

    def get_relationship_iocs(self, sha256: str) -> Dict[str, List[Dict[str, Any]]]:
        relationships = {}
        for rel in ("contacted_domains", "contacted_ips", "contacted_urls", "dropped_files"):
            resp = self.session.get(f"{VT_BASE}/files/{sha256}/{rel}", params={"limit": 20}, timeout=(5, 20))
            if resp.status_code in {400, 403, 404}:
                relationships[rel] = []
                continue
            self._raise(resp)
            relationships[rel] = resp.json().get("data", []) or []
        return relationships

    @staticmethod
    def _raise(resp: requests.Response) -> None:
        if resp.ok:
            return
        try:
            detail = resp.json().get("error", {}).get("message") or resp.text
        except Exception:
            detail = resp.text
        raise VirusTotalError(f"VirusTotal API error {resp.status_code}: {detail[:300]}")


def _file_info(path: str, filename: str) -> Dict[str, Any]:
    h_md5 = hashlib.md5()
    h_sha1 = hashlib.sha1()
    h_sha256 = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h_md5.update(chunk)
            h_sha1.update(chunk)
            h_sha256.update(chunk)
    size = os.path.getsize(path)
    return {
        "filename": filename,
        "size_bytes": size,
        "size_human": _human_size(size),
        "hashes": {
            "md5": h_md5.hexdigest(),
            "sha1": h_sha1.hexdigest(),
            "sha256": h_sha256.hexdigest(),
        },
    }


def _build_result(
    file_info: Dict[str, Any],
    attrs: Dict[str, Any],
    behaviours: List[Dict[str, Any]],
    relationships: Dict[str, List[Dict[str, Any]]],
    stages: List[str],
) -> Dict[str, Any]:
    stats = attrs.get("last_analysis_stats") or {}
    sandbox_verdicts = attrs.get("sandbox_verdicts") or {}
    threat_severity = attrs.get("threat_severity") or {}
    threat_verdict = attrs.get("threat_verdict") or "VERDICT_UNKNOWN"
    score = _score(stats, sandbox_verdicts, threat_verdict, threat_severity)
    verdict = _verdict(score, stats, sandbox_verdicts, threat_verdict, threat_severity)
    iocs = _relationship_iocs(relationships)
    indicators = _threat_indicators(attrs, behaviours, relationships)

    return {
        "analysis_kind": "virustotal",
        "sandbox_info": "VirusTotal cloud analysis plus local free enrichment. The file is uploaded to VirusTotal if its hash is unknown, and a no-key local scan layer adds extra signatures and investigation leads.",
        "analysis_stages": stages,
        "file_info": file_info,
        "metadata": {
            "file_type": attrs.get("type_description") or attrs.get("type_tag") or "Unknown",
            "type_extension": attrs.get("type_extension") or "",
            "meaningful_name": attrs.get("meaningful_name") or file_info["filename"],
            "first_seen": _ts(attrs.get("first_submission_date")),
            "last_analysis": _ts(attrs.get("last_analysis_date")),
            "times_submitted": attrs.get("times_submitted", 0),
            "reputation": attrs.get("reputation", 0),
            "threat_verdict": threat_verdict,
            "threat_severity": threat_severity.get("threat_severity_level", "SEVERITY_UNKNOWN"),
            "vt_link": f"https://www.virustotal.com/gui/file/{file_info['hashes']['sha256']}",
        },
        "permissions": [],
        "dangerous_permissions": [],
        "components": {},
        "intent_filters": [],
        "strings": [],
        "classes": [],
        "native_libs": [],
        "asset_inventory": {},
        "dex_info": {},
        "cert_info": {},
        "archive_analysis": {},
        "office_analysis": {},
        "pe_analysis": {},
        "iocs": iocs,
        "threat_indicators": indicators,
        "threat_score": score,
        "verdict": verdict,
        "tool_results": _tool_results(attrs, behaviours, relationships),
    }


def _score(stats: Dict[str, int], sandbox_verdicts: Dict[str, Any], threat_verdict: str, severity: Dict[str, Any]) -> int:
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    undetected = int(stats.get("undetected", 0) or 0)
    total = max(1, malicious + suspicious + harmless + undetected)
    score = min(78, (malicious * 5) + (suspicious * 3))
    score += min(12, int((malicious / total) * 30))

    bad_sandbox = [
        v for v in sandbox_verdicts.values()
        if str(v.get("category", "")).lower() in {"malicious", "suspicious"}
    ]
    if bad_sandbox:
        score = max(score, 65)
        score += min(18, max(int(v.get("confidence", 0) or 0) for v in bad_sandbox) // 5)

    if threat_verdict == "VERDICT_MALICIOUS":
        score = max(score, 82)
    elif threat_verdict == "VERDICT_SUSPICIOUS":
        score = max(score, 45)
    elif threat_verdict == "VERDICT_UNDETECTED" and malicious == 0 and suspicious == 0 and not bad_sandbox:
        score = min(score, 10)

    level = severity.get("threat_severity_level")
    if level == "SEVERITY_HIGH":
        score = max(score, 82)
    elif level == "SEVERITY_MEDIUM":
        score = max(score, 55)
    elif level == "SEVERITY_LOW":
        score = max(score, 25)
    elif level == "SEVERITY_NONE" and malicious == 0 and suspicious == 0:
        score = min(score, 10)
    return max(0, min(100, int(round(score))))


def _verdict(score: int, stats: Dict[str, int], sandbox_verdicts: Dict[str, Any], threat_verdict: str, severity: Dict[str, Any]) -> Dict[str, Any]:
    if score >= 75:
        level = "CRITICAL"
    elif score >= 50:
        level = "HIGH"
    elif score >= 25:
        level = "SUSPICIOUS"
    else:
        level = "LOW"

    reasons = []
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    if malicious or suspicious:
        reasons.append(f"VirusTotal engines: {malicious} malicious, {suspicious} suspicious")
    bad_sandbox = [v for v in sandbox_verdicts.values() if str(v.get("category", "")).lower() in {"malicious", "suspicious"}]
    if bad_sandbox:
        names = ", ".join(v.get("sandbox_name", "sandbox") for v in bad_sandbox[:3])
        reasons.append(f"Sandbox verdict present: {names}")
    if threat_verdict and threat_verdict != "VERDICT_UNKNOWN":
        reasons.append(threat_verdict.replace("_", " ").title())
    desc = severity.get("level_description")
    if desc:
        reasons.append(desc)
    if not reasons:
        reasons.append("No VirusTotal static or sandbox evidence currently indicates malware")
    return {"level": level, "score": score, "reasons": reasons}


def _relationship_iocs(relationships: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    items = []
    for rel, typ, label in (
        ("contacted_domains", "domain", "Contacted Domain"),
        ("contacted_ips", "ip_address", "Contacted IP"),
        ("contacted_urls", "generic_url", "Contacted URL"),
        ("dropped_files", "dropped_file", "Dropped File"),
    ):
        for obj in relationships.get(rel, [])[:20]:
            value = obj.get("id") or obj.get("attributes", {}).get("url") or obj.get("attributes", {}).get("meaningful_name")
            if not value:
                continue
            attrs = obj.get("attributes", {}) or {}
            stats = attrs.get("last_analysis_stats") or {}
            malicious = int(stats.get("malicious", 0) or 0)
            suspicious = int(stats.get("suspicious", 0) or 0)
            benign_target = _is_benign_runtime_target(value)
            severity = "HIGH" if malicious else "MEDIUM" if suspicious else "LOW"
            confidence = "active" if malicious else "suspicious" if suspicious else "artifact"
            items.append({
                "type": typ,
                "label": label,
                "value": value,
                "severity": severity,
                "confidence": confidence if rel.startswith("contacted") else "suspicious",
                "evidence_role": "dynamic",
                "evidence_reason": (
                    f"VirusTotal relationship: {rel}"
                    if malicious or suspicious
                    else f"VirusTotal observed benign-or-unrated runtime contact: {rel}"
                ),
            })
            if benign_target and not (malicious or suspicious):
                items[-1]["evidence_role"] = "artifact"
    return _dedupe_iocs(items)


def _threat_indicators(attrs: Dict[str, Any], behaviours: List[Dict[str, Any]], relationships: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, str]]:
    indicators = []
    for sandbox_name, verdict in (attrs.get("sandbox_verdicts") or {}).items():
        category = str(verdict.get("category", "")).upper()
        if category in {"MALICIOUS", "SUSPICIOUS"}:
            indicators.append({
                "type": "VT_SANDBOX_VERDICT",
                "label": f"{sandbox_name}: {category}",
                "detail": ", ".join(verdict.get("malware_classification") or verdict.get("malware_names") or [category]),
                "severity": "CRITICAL" if category == "MALICIOUS" else "HIGH",
            })

    for rule in (attrs.get("crowdsourced_yara_results") or [])[:10]:
        indicators.append({
            "type": "VT_YARA",
            "label": rule.get("rule_name", "Crowdsourced YARA match"),
            "detail": rule.get("description") or rule.get("ruleset_name") or "VirusTotal YARA match",
            "severity": "HIGH",
        })

    for rule in (attrs.get("sigma_analysis_results") or [])[:10]:
        level = str(rule.get("rule_level", "medium")).upper()
        indicators.append({
            "type": "VT_SIGMA",
            "label": rule.get("rule_title", "Sigma behaviour rule"),
            "detail": rule.get("rule_description") or "VirusTotal Sigma behaviour match",
            "severity": "CRITICAL" if level == "CRITICAL" else "HIGH" if level == "HIGH" else "MEDIUM",
        })

    suspicious_runtime_targets = _count_suspicious_runtime_targets(relationships)
    if suspicious_runtime_targets:
        indicators.append({
            "type": "VT_DYNAMIC_NETWORK",
            "label": "Runtime network activity observed",
            "detail": f"VirusTotal behaviour relationships include {suspicious_runtime_targets} contacted infrastructure item(s) with suspicious or malicious reputation.",
            "severity": "HIGH",
        })
    if relationships.get("dropped_files"):
        indicators.append({
            "type": "VT_DROPPED_FILES",
            "label": "Dropped files observed",
            "detail": "VirusTotal behaviour relationships include dropped child files.",
            "severity": "HIGH",
        })
    return indicators


def _tool_results(attrs: Dict[str, Any], behaviours: List[Dict[str, Any]], relationships: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    stats = attrs.get("last_analysis_stats") or {}
    sandbox_verdicts = attrs.get("sandbox_verdicts") or {}
    return [
        {
            "name": "virustotal_static_multiscan",
            "status": "ok" if stats else "unavailable",
            "summary": stats,
            "findings": [],
        },
        {
            "name": "virustotal_dynamic_sandbox",
            "status": "ok" if behaviours or sandbox_verdicts else "unavailable",
            "summary": {
                "sandbox_verdicts": sandbox_verdicts,
                "behaviour_reports": len(behaviours),
            },
            "findings": [],
        },
        {
            "name": "virustotal_relationships",
            "status": "ok",
            "summary": {key: len(value) for key, value in relationships.items()},
            "findings": [],
        },
    ]


def _dedupe_iocs(iocs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen = set()
    deduped = []
    for ioc in iocs:
        key = (ioc.get("type"), ioc.get("value"))
        if key not in seen:
            seen.add(key)
            deduped.append(ioc)
    return deduped


def _count_suspicious_runtime_targets(relationships: Dict[str, List[Dict[str, Any]]]) -> int:
    count = 0
    for rel in ("contacted_domains", "contacted_ips", "contacted_urls"):
        for obj in relationships.get(rel, [])[:20]:
            attrs = obj.get("attributes", {}) or {}
            stats = attrs.get("last_analysis_stats") or {}
            malicious = int(stats.get("malicious", 0) or 0)
            suspicious = int(stats.get("suspicious", 0) or 0)
            value = obj.get("id") or attrs.get("url") or attrs.get("meaningful_name") or ""
            if malicious or suspicious:
                count += 1
            elif value and not _is_benign_runtime_target(value):
                count += 1
    return count


def _is_benign_runtime_target(value: str) -> bool:
    host = _extract_host(value)
    if not host:
        return False
    if _is_private_or_reserved_ip(host):
        return True
    benign_suffixes = (
        "google.com", "googleapis.com", "gstatic.com", "android.com", "googleusercontent.com",
        "firebaseio.com", "firebaseapp.com", "appspot.com", "crashlytics.com",
        "github.com", "githubusercontent.com", "github.io",
        "facebook.com", "facebook.net", "instagram.com", "whatsapp.com", "whatsapp.net",
        "telegram.org", "youtube.com", "ytimg.com", "x.com", "twitter.com",
        "cloudflare.com", "cloudflare.net", "amazonaws.com", "azureedge.net", "akamaized.net",
        "razorpay.com", "paytm.com", "phonepe.com", "okta.com", "auth0.com",
    )
    return any(host == suffix or host.endswith(f".{suffix}") for suffix in benign_suffixes)


def _extract_host(value: str) -> str:
    text = str(value or "").strip().lower()
    if not text:
        return ""
    if "://" in text:
        try:
            return (urlparse(text).hostname or "").lower()
        except Exception:
            return ""
    return text.split("/")[0].split(":")[0].strip("[]")


def _is_private_or_reserved_ip(host: str) -> bool:
    if not host or any(ch for ch in host if not (ch.isdigit() or ch == ".")):
        return False
    if host in {"0.0.0.0", "127.0.0.1", "255.255.255.255"}:
        return True
    if host.startswith(("10.", "192.168.", "169.254.")):
        return True
    if host.startswith("172."):
        parts = host.split(".")
        try:
            second = int(parts[1])
            return 16 <= second <= 31
        except Exception:
            return False
    return False


def _ts(value: Any) -> str:
    if not value:
        return ""
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(int(value)))
    except Exception:
        return str(value)


def _human_size(size: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"
