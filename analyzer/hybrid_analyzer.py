"""
Hybrid Analysis enrichment adapter.

Uses the official Falcon Sandbox / Hybrid Analysis API v2 for:
  - hash search
  - optional file detonation submission
  - summary retrieval

This layer is additive. It enriches an existing result with dynamic/runtime
evidence and adjusts the threat score when Hybrid has stronger evidence than
local static analysis or VirusTotal alone.
"""

from __future__ import annotations

import hashlib
import os
import time
from typing import Any, Dict, List, Optional
from urllib.parse import quote

import requests


HA_BASE = "https://hybrid-analysis.com/api/v2"
DEFAULT_WINDOWS_ENV = 160
DEFAULT_ANDROID_ENV = 200


class HybridAnalysisError(Exception):
    pass


def enrich_with_hybrid_analysis(
    result: Dict[str, Any],
    path: str,
    filename: str,
    api_key: str,
    windows_env_id: int = DEFAULT_WINDOWS_ENV,
    android_env_id: int = DEFAULT_ANDROID_ENV,
    poll_seconds: int = 120,
) -> Dict[str, Any]:
    result.setdefault("providers", [])
    if "Hybrid Analysis" not in result["providers"]:
        result["providers"].append("Hybrid Analysis")

    if not api_key:
        result.setdefault("tool_results", []).append({
            "name": "hybrid_analysis",
            "status": "unavailable",
            "reason": "HYBRID_ANALYSIS_API_KEY is not configured",
            "summary": {},
            "findings": [],
        })
        return result

    file_info = result.get("file_info") or _file_info(path, filename)
    result["file_info"] = _merge_dict(result.get("file_info", {}), file_info)
    sha256 = file_info["hashes"]["sha256"]
    client = HybridAnalysisClient(api_key)

    summary = None
    report_ref = None
    stages = result.setdefault("analysis_stages", [])
    if "hybrid_hash_lookup" not in stages:
        stages.append("hybrid_hash_lookup")

    try:
        reports = client.search_hash(sha256)
        report_ref = _choose_report(reports, filename)

        if report_ref and str(report_ref.get("state", "")).upper() in {"SUCCESS", "PARTIAL_SUCCESS"}:
            summary = client.get_summary(report_ref["id"])
        elif report_ref and report_ref.get("id"):
            if "hybrid_analysis_poll" not in stages:
                stages.append("hybrid_analysis_poll")
            client.wait_for_state(report_ref["id"], poll_seconds=poll_seconds)
            summary = client.get_summary(report_ref["id"])

        if summary is None:
            env_id = _environment_for_file(filename, windows_env_id, android_env_id)
            if "hybrid_file_submit" not in stages:
                stages.append("hybrid_file_submit")
            submission = client.submit_file(path, filename, env_id)
            report_id = submission.get("job_id") or _report_id_from_submission(submission)
            if report_id:
                if "hybrid_analysis_poll" not in stages:
                    stages.append("hybrid_analysis_poll")
                client.wait_for_state(report_id, poll_seconds=poll_seconds)
                summary = client.get_summary(report_id)

        if summary:
            if "hybrid_summary" not in stages:
                stages.append("hybrid_summary")
            _merge_summary(result, summary)
        else:
            result.setdefault("tool_results", []).append({
                "name": "hybrid_analysis",
                "status": "unavailable",
                "reason": "Hybrid Analysis returned no completed summary for this sample yet",
                "summary": {},
                "findings": [],
            })
    except Exception as exc:
        result.setdefault("tool_results", []).append({
            "name": "hybrid_analysis",
            "status": "error",
            "error": str(exc),
            "summary": {},
            "findings": [],
        })

    return result


class HybridAnalysisClient:
    def __init__(self, api_key: str):
        self.session = requests.Session()
        self.session.headers.update({
            "api-key": api_key.strip(),
            "User-Agent": "Falcon",
            "Accept": "application/json",
        })

    def search_hash(self, sha256: str) -> List[Dict[str, Any]]:
        resp = self.session.get(f"{HA_BASE}/search/hash", params={"hash": sha256}, timeout=(5, 30))
        if resp.status_code == 404:
            return []
        self._raise(resp)
        payload = resp.json()
        if isinstance(payload, list):
            return payload
        if isinstance(payload, dict):
            reports = payload.get("reports")
            if isinstance(reports, list):
                return reports
            if isinstance(payload.get("result"), list):
                return payload["result"]
            if payload.get("job_id") or payload.get("sha256"):
                return [payload]
        return []

    def submit_file(self, path: str, filename: str, environment_id: int) -> Dict[str, Any]:
        data = {
            "environment_id": str(environment_id),
            "no_share_third_party": "true",
            "allow_community_access": "false",
        }
        with open(path, "rb") as handle:
            resp = self.session.post(
                f"{HA_BASE}/submit/file",
                data=data,
                files={"file": (filename, handle)},
                timeout=(20, 240),
            )
        self._raise(resp)
        payload = resp.json()
        if not isinstance(payload, dict):
            raise HybridAnalysisError("Hybrid Analysis submit response was not a JSON object.")
        return payload

    def wait_for_state(self, report_id: str, poll_seconds: int = 120) -> Dict[str, Any]:
        deadline = time.time() + poll_seconds
        last_payload: Dict[str, Any] = {}
        encoded = quote(str(report_id), safe="")
        while time.time() < deadline:
            resp = self.session.get(f"{HA_BASE}/report/{encoded}/state", timeout=(5, 30))
            self._raise(resp)
            last_payload = resp.json()
            state = str(last_payload.get("state", "")).upper()
            if state in {"SUCCESS", "PARTIAL_SUCCESS", "ERROR"}:
                return last_payload
            time.sleep(6)
        return last_payload

    def get_summary(self, report_id: str) -> Optional[Dict[str, Any]]:
        encoded = quote(str(report_id), safe="")
        resp = self.session.get(f"{HA_BASE}/report/{encoded}/summary", timeout=(5, 45))
        if resp.status_code in {404, 410}:
            return None
        self._raise(resp)
        payload = resp.json()
        return payload if isinstance(payload, dict) else None

    @staticmethod
    def _raise(resp: requests.Response) -> None:
        if resp.ok:
            return
        try:
            payload = resp.json()
            if isinstance(payload, dict):
                detail = payload.get("message") or payload.get("error") or str(payload)
            else:
                detail = str(payload)
        except Exception:
            detail = resp.text
        raise HybridAnalysisError(f"Hybrid Analysis API error {resp.status_code}: {str(detail)[:300]}")


def _merge_summary(result: Dict[str, Any], summary: Dict[str, Any]) -> None:
    metadata = result.setdefault("metadata", {})
    metadata["hybrid_verdict"] = summary.get("verdict") or "UNKNOWN"
    metadata["hybrid_threat_score"] = summary.get("threat_score", 0)
    metadata["hybrid_environment"] = summary.get("environment_description") or ""
    metadata["hybrid_av_detect"] = summary.get("av_detect", 0)
    if summary.get("analysis_start_time"):
        metadata["hybrid_analysis_start_time"] = summary.get("analysis_start_time")

    hybrid_iocs = _summary_iocs(summary)
    hybrid_indicators = _summary_indicators(summary)
    result["iocs"] = _merge_iocs(result.get("iocs", []), hybrid_iocs)
    result.setdefault("threat_indicators", []).extend(hybrid_indicators)
    result.setdefault("tool_results", []).append(_summary_tool_result(summary, hybrid_indicators))
    result["threat_score"] = _merge_hybrid_score(result.get("threat_score", 0), summary, hybrid_indicators)
    result["verdict"] = _merge_verdict(result.get("verdict") or {}, summary, result["threat_score"])

    result.setdefault("hybrid_analysis", {})
    result["hybrid_analysis"].update({
        "verdict": summary.get("verdict"),
        "threat_score": int(summary.get("threat_score", 0) or 0),
        "environment": summary.get("environment_description"),
        "network_connections": int(summary.get("total_network_connections", 0) or 0),
        "process_count": int(summary.get("total_processes", 0) or 0),
        "signature_count": int(summary.get("total_signatures", 0) or 0),
    })


def _summary_iocs(summary: Dict[str, Any]) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    suspicious_runtime = _has_suspicious_runtime(summary)
    for domain in summary.get("domains") or []:
        items.append({
            "type": "domain",
            "label": "Hybrid Contacted Domain",
            "value": domain,
            "severity": "HIGH" if suspicious_runtime and not _is_benign_runtime_target(domain) else "LOW",
            "confidence": "active" if suspicious_runtime and not _is_benign_runtime_target(domain) else "artifact",
            "evidence_role": "dynamic",
            "evidence_reason": (
                "Hybrid Analysis runtime detonation contacted this domain during suspicious execution"
                if suspicious_runtime and not _is_benign_runtime_target(domain)
                else "Hybrid Analysis observed runtime contact to benign-or-unrated domain"
            ),
            "sources": ["Hybrid Analysis"],
        })
    for host in summary.get("hosts") or []:
        items.append({
            "type": "ip_address",
            "label": "Hybrid Contacted Host",
            "value": host,
            "severity": "HIGH" if suspicious_runtime and not _is_benign_runtime_target(host) else "LOW",
            "confidence": "active" if suspicious_runtime and not _is_benign_runtime_target(host) else "artifact",
            "evidence_role": "dynamic",
            "evidence_reason": (
                "Hybrid Analysis runtime detonation contacted this host during suspicious execution"
                if suspicious_runtime and not _is_benign_runtime_target(host)
                else "Hybrid Analysis observed runtime contact to benign-or-unrated host"
            ),
            "sources": ["Hybrid Analysis"],
        })
    for host in summary.get("compromised_hosts") or []:
        items.append({
            "type": "ip_address",
            "label": "Compromised Host",
            "value": host,
            "severity": "CRITICAL",
            "confidence": "active",
            "evidence_role": "dynamic",
            "evidence_reason": "Hybrid Analysis marked this infrastructure as compromised",
            "sources": ["Hybrid Analysis"],
        })
    for dropped in summary.get("extracted_files") or []:
        dropped_hash = dropped.get("sha256") or dropped.get("md5") or dropped.get("name")
        if not dropped_hash:
            continue
        items.append({
            "type": "dropped_file",
            "label": "Hybrid Dropped File",
            "value": dropped_hash,
            "severity": "HIGH",
            "confidence": "suspicious",
            "evidence_role": "dynamic",
            "evidence_reason": "Hybrid Analysis extracted or dropped this file during runtime",
            "sources": ["Hybrid Analysis"],
        })
    return _merge_iocs([], items)


def _summary_indicators(summary: Dict[str, Any]) -> List[Dict[str, Any]]:
    indicators: List[Dict[str, Any]] = []
    verdict = str(summary.get("verdict") or "").upper()
    if verdict and verdict not in {"", "UNKNOWN", "NO_SPECIFIC_THREAT"}:
        indicators.append({
            "type": "HA_VERDICT",
            "label": f"Hybrid Analysis verdict: {verdict}",
            "detail": f"Threat score {int(summary.get('threat_score', 0) or 0)}/100 in {summary.get('environment_description') or 'sandbox environment'}",
            "severity": "CRITICAL" if "MALICIOUS" in verdict else "HIGH" if "SUSPICIOUS" in verdict else "MEDIUM",
        })

    if (summary.get("total_network_connections") or 0) and _has_suspicious_runtime(summary):
        indicators.append({
            "type": "HA_RUNTIME_NETWORK",
            "label": "Runtime network activity observed",
            "detail": f"{int(summary.get('total_network_connections', 0) or 0)} runtime network connection(s) with contacted infrastructure recorded by Hybrid Analysis",
            "severity": "HIGH",
        })

    if summary.get("mitre_attcks"):
        tactics = [t.get("attck_id") for t in summary.get("mitre_attcks", []) if t.get("attck_id")]
        if tactics:
            indicators.append({
                "type": "HA_MITRE",
                "label": "MITRE ATT&CK techniques mapped",
                "detail": ", ".join(tactics[:8]),
                "severity": "HIGH",
            })

    for sig in (summary.get("signatures") or [])[:8]:
        level = str(sig.get("threat_level_human") or "").upper()
        indicators.append({
            "type": "HA_SIGNATURE",
            "label": sig.get("name") or sig.get("identifier") or "Hybrid sandbox signature",
            "detail": sig.get("description") or sig.get("category") or "Runtime signature match",
            "severity": "CRITICAL" if level == "HIGH" else "HIGH" if level in {"SUSPICIOUS", "MEDIUM"} else "MEDIUM",
        })
    return indicators


def _summary_tool_result(summary: Dict[str, Any], indicators: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "name": "hybrid_analysis",
        "status": "ok",
        "summary": {
            "verdict": summary.get("verdict"),
            "threat_score": summary.get("threat_score"),
            "environment_description": summary.get("environment_description"),
            "domains": len(summary.get("domains") or []),
            "hosts": len(summary.get("hosts") or []),
            "compromised_hosts": len(summary.get("compromised_hosts") or []),
            "total_network_connections": summary.get("total_network_connections", 0),
            "total_processes": summary.get("total_processes", 0),
            "total_signatures": summary.get("total_signatures", 0),
        },
        "findings": [
            {"severity": ind.get("severity", "LOW"), "label": ind.get("label", "Hybrid finding")}
            for ind in indicators[:12]
        ],
    }


def _merge_hybrid_score(current_score: int, summary: Dict[str, Any], indicators: List[Dict[str, Any]]) -> int:
    score = int(current_score or 0)
    ha_score = int(summary.get("threat_score", 0) or 0)
    verdict = str(summary.get("verdict") or "").upper()
    signature_count = int(summary.get("total_signatures", 0) or 0)
    net_count = int(summary.get("total_network_connections", 0) or 0)
    compromised = len(summary.get("compromised_hosts") or [])

    mapped = min(95, int(round(ha_score * 0.9)))
    score = max(score, mapped)

    if "MALICIOUS" in verdict:
        score = max(score, 84)
    elif "SUSPICIOUS" in verdict:
        score = max(score, 52)
    elif verdict in {"NO_SPECIFIC_THREAT", "UNDETECTED", "UNKNOWN"} and ha_score <= 10 and score < 25:
        score = min(score, 15)

    if compromised:
        score = max(score, 88)
    elif net_count and _has_suspicious_runtime(summary):
        score = max(score, 58 if ha_score >= 35 else 38)

    if signature_count >= 8:
        score = max(score, 70)
    elif signature_count >= 3:
        score = max(score, 55)

    if any(ind.get("type") == "HA_MITRE" for ind in indicators) and score >= 45:
        score = min(100, score + 4)
    if not _has_suspicious_runtime(summary) and verdict in {"NO_SPECIFIC_THREAT", "UNDETECTED", "UNKNOWN"} and signature_count < 3 and not compromised:
        score = min(score, 15)
    return max(0, min(100, int(score)))


def _merge_verdict(existing: Dict[str, Any], summary: Dict[str, Any], score: int) -> Dict[str, Any]:
    if score >= 75:
        level = "CRITICAL"
    elif score >= 50:
        level = "HIGH"
    elif score >= 25:
        level = "SUSPICIOUS"
    else:
        level = "LOW"

    reasons = list(existing.get("reasons") or [])
    verdict = str(summary.get("verdict") or "").replace("_", " ").title()
    if verdict:
        reasons.append(f"Hybrid Analysis verdict: {verdict}")
    if summary.get("total_network_connections"):
        reasons.append(f"Hybrid runtime network activity: {int(summary.get('total_network_connections', 0))} connection(s)")
    if summary.get("total_signatures"):
        reasons.append(f"Hybrid sandbox signatures: {int(summary.get('total_signatures', 0))}")
    return {"level": level, "score": score, "reasons": list(dict.fromkeys(reasons))[:8]}


def _choose_report(reports: List[Dict[str, Any]], filename: str) -> Optional[Dict[str, Any]]:
    if not reports:
        return None
    preferred = []
    fallback = []
    android_exts = {".apk", ".apkm", ".xapk"}
    is_android = os.path.splitext(filename)[1].lower() in android_exts
    for report in reports:
        item = {
            "id": report.get("id") or report.get("job_id") or _report_id_from_submission(report),
            "state": report.get("state"),
            "environment_id": report.get("environment_id"),
            "environment_description": report.get("environment_description", ""),
        }
        env_desc = str(item.get("environment_description") or "").lower()
        if is_android and "android" in env_desc:
            preferred.append(item)
        elif (not is_android) and any(token in env_desc for token in ("windows", "win10", "win 10")):
            preferred.append(item)
        fallback.append(item)
    ordered = preferred + [item for item in fallback if item not in preferred]
    for item in ordered:
        if item.get("id"):
            return item
    return None


def _environment_for_file(filename: str, windows_env_id: int, android_env_id: int) -> int:
    ext = os.path.splitext(filename)[1].lower()
    if ext in {".apk", ".apkm", ".xapk"}:
        return int(android_env_id or DEFAULT_ANDROID_ENV)
    return int(windows_env_id or DEFAULT_WINDOWS_ENV)


def _has_suspicious_runtime(summary: Dict[str, Any]) -> bool:
    verdict = str(summary.get("verdict") or "").upper()
    if "MALICIOUS" in verdict or "SUSPICIOUS" in verdict:
        return True
    if len(summary.get("compromised_hosts") or []):
        return True
    if int(summary.get("total_signatures", 0) or 0) >= 3:
        return True
    if int(summary.get("threat_score", 0) or 0) >= 35:
        for value in list(summary.get("domains") or []) + list(summary.get("hosts") or []):
            if not _is_benign_runtime_target(str(value)):
                return True
    return False


def _is_benign_runtime_target(value: str) -> bool:
    host = str(value or "").strip().lower().split("/")[0].split(":")[0].strip("[]")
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


def _report_id_from_submission(payload: Dict[str, Any]) -> Optional[str]:
    sha256 = payload.get("sha256")
    environment_id = payload.get("environment_id")
    if sha256 and environment_id:
        return f"{sha256}:{environment_id}"
    return None


def _file_info(path: str, filename: str) -> Dict[str, Any]:
    size = os.path.getsize(path)
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {
        "filename": filename,
        "size_bytes": size,
        "size_human": _human_size(size),
        "hashes": {
            "md5": md5.hexdigest(),
            "sha1": sha1.hexdigest(),
            "sha256": sha256.hexdigest(),
        },
    }


def _merge_iocs(existing: List[Dict[str, Any]], new_items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    merged: Dict[tuple[str, str], Dict[str, Any]] = {}
    order: List[tuple[str, str]] = []
    for item in list(existing or []) + list(new_items or []):
        key = (item.get("type") or "", item.get("value") or "")
        if key not in merged:
            clone = dict(item)
            clone["sources"] = list(dict.fromkeys(clone.get("sources") or [_infer_source(clone)]))
            merged[key] = clone
            order.append(key)
            continue

        target = merged[key]
        target["sources"] = list(dict.fromkeys((target.get("sources") or []) + (item.get("sources") or [_infer_source(item)])))
        target["evidence_reason"] = _merge_text(target.get("evidence_reason"), item.get("evidence_reason"))
        target["confidence"] = _stronger_confidence(target.get("confidence"), item.get("confidence"))
        target["severity"] = _stronger_severity(target.get("severity"), item.get("severity"))
        if not target.get("label") and item.get("label"):
            target["label"] = item["label"]
    return [merged[key] for key in order]


def _merge_text(a: Any, b: Any) -> str:
    parts = [str(x).strip() for x in (a, b) if str(x or "").strip()]
    return " | ".join(list(dict.fromkeys(parts)))


def _stronger_confidence(a: Any, b: Any) -> str:
    order = {"test": 0, "artifact": 1, "unknown": 2, "suspicious": 3, "active": 4}
    values = [str(v or "unknown") for v in (a, b)]
    return max(values, key=lambda v: order.get(v, 0))


def _stronger_severity(a: Any, b: Any) -> str:
    order = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    values = [str(v or "LOW").upper() for v in (a, b)]
    return max(values, key=lambda v: order.get(v, 1))


def _infer_source(item: Dict[str, Any]) -> str:
    reason = str(item.get("evidence_reason") or "")
    if "VirusTotal" in reason:
        return "VirusTotal"
    if "Hybrid Analysis" in reason or "Hybrid" in reason:
        return "Hybrid Analysis"
    return "Local"


def _merge_dict(primary: Dict[str, Any], secondary: Dict[str, Any]) -> Dict[str, Any]:
    merged = dict(primary or {})
    for key, value in (secondary or {}).items():
        if key not in merged or _is_empty_value(merged[key]):
            merged[key] = value
    return merged


def _human_size(size: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def _is_empty_value(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, str):
        return value.strip() in {"", "Unknown", "N/A"}
    if isinstance(value, (list, tuple, dict, set)):
        return len(value) == 0
    if isinstance(value, (int, float)):
        return value == 0
    return False
