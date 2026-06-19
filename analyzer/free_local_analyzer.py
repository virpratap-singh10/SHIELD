"""
Free local evidence enrichment.

This layer does not try to be an antivirus verdict. It exists to unpack files,
extract hardcoded communications, and surface investigation leads without any
API keys:
  - APK static unpack analysis via the existing sandboxed analyzer
  - Generic file static triage for archives, PE files, Office docs, scripts
"""

from __future__ import annotations

import os
import zipfile
from typing import Any, Dict, List

from analyzer.file_analyzer import (
    analyze_general_file,
    build_general_verdict,
    classify_file_iocs,
    compute_general_threat_score,
)
from analyzer.apk_analyzer import classify_iocs as classify_apk_iocs
from analyzer.pattern_extractor import extract_iocs
from analyzer.sandbox import sandboxed_analyze


def analyze_with_free_local_only(path: str, filename: str) -> Dict[str, Any]:
    base = {
        "status": "ok",
        "analysis_kind": "local_only",
        "sandbox_info": "Local no-key static unpack and lead extraction only. The sample was never executed.",
        "analysis_stages": [],
        "file_info": {"filename": filename},
        "metadata": {"meaningful_name": filename, "file_type": "Unknown", "threat_verdict": "LOCAL_ONLY"},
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
        "iocs": [],
        "threat_indicators": [],
        "threat_score": 0,
        "verdict": {"level": "LOW", "score": 0, "reasons": ["local analysis only"]},
        "tool_results": [],
    }
    return enrich_with_free_local_tools(base, path, filename)


def enrich_with_free_local_tools(result: Dict[str, Any], path: str, filename: str) -> Dict[str, Any]:
    ext = os.path.splitext(filename)[1].lower()
    if ext == ".apk":
        local, error = _analyze_local_apk(path, filename)
        if not error and local:
            _merge_local_result(result, local, "local_apk_unpack")
        else:
            result.setdefault("tool_results", []).append({
                "name": "local_apk_unpack",
                "status": "error" if error else "unavailable",
                "error": error or "Local APK unpack unavailable",
                "summary": {},
                "findings": [],
            })
    else:
        local = _analyze_local_generic(path, filename)
        _merge_local_result(result, local, "local_static_enrichment")

    result["verdict"] = _rebuild_verdict(result)
    return result


def _analyze_local_apk(path: str, filename: str) -> tuple[Dict[str, Any] | None, str | None]:
    apk_data, error = sandboxed_analyze(path)
    if error or not apk_data:
        return None, error or "Unknown APK local analysis error"
    apk_data["file_info"]["filename"] = filename
    apk_iocs = apk_data.get("strings", [])
    classified = classify_apk_iocs(extract_iocs(apk_iocs), apk_data)
    apk_data["local_iocs"] = classified
    apk_data["local_score"] = _score_local_apk(apk_data, classified)
    return apk_data, None


def _analyze_local_generic(path: str, filename: str) -> Dict[str, Any]:
    generic = analyze_general_file(path, filename)
    iocs = classify_file_iocs(extract_iocs(generic.get("strings", [])), generic)
    generic["local_iocs"] = iocs
    generic["local_score"] = compute_general_threat_score(generic, iocs)
    generic["local_verdict"] = build_general_verdict(generic["local_score"], generic, iocs)
    return generic


def _merge_local_result(result: Dict[str, Any], local: Dict[str, Any], stage_name: str) -> None:
    result.setdefault("analysis_stages", []).append(stage_name)
    result.setdefault("tool_results", []).extend(local.get("tool_results", []))
    result.setdefault("threat_indicators", []).extend(local.get("threat_indicators", []))
    result["iocs"] = _merge_iocs(result.get("iocs", []), local.get("local_iocs", []))
    if result.get("analysis_kind") in {"local_only", "generic_file", "apk"} and local.get("analysis_kind"):
        result["analysis_kind"] = local.get("analysis_kind")

    # Keep the stronger local metadata/details when VT is sparse.
    result["metadata"] = _prefer_nonempty(result.get("metadata", {}), local.get("metadata", {}))
    for key in ("permissions", "dangerous_permissions", "components", "intent_filters", "native_libs", "asset_inventory", "dex_info", "cert_info"):
        if local.get(key):
            result[key] = local.get(key)

    if local.get("local_score", 0) >= 75:
        result["threat_score"] = max(int(result.get("threat_score", 0)), 76)
    elif local.get("local_score", 0) >= 50:
        result["threat_score"] = max(int(result.get("threat_score", 0)), 58)
    elif local.get("local_score", 0) >= 25:
        result["threat_score"] = max(int(result.get("threat_score", 0)), 32)

    result.setdefault("local_analysis", {})
    result["local_analysis"].update({
        "score": int(local.get("local_score", 0) or 0),
        "lead_count": len(local.get("local_iocs", [])),
        "kind": local.get("analysis_kind"),
    })


def _score_local_apk(apk_data: Dict[str, Any], iocs: List[Dict[str, Any]]) -> int:
    score = 0
    critical_indicators = sum(1 for i in apk_data.get("threat_indicators", []) if i.get("severity") == "CRITICAL")
    high_indicators = sum(1 for i in apk_data.get("threat_indicators", []) if i.get("severity") == "HIGH")
    active_iocs = [i for i in iocs if i.get("confidence") in {"active", "suspicious"}]
    score += min(40, critical_indicators * 10 + high_indicators * 5)
    score += min(25, len(active_iocs) * 4)
    if apk_data.get("asset_inventory", {}).get("suspicious_files"):
        score += 15
    if apk_data.get("native_libs"):
        score += 5
    if apk_data.get("dex_info", {}).get("multidex"):
        score += 4
    package = str((apk_data.get("metadata") or {}).get("package", "")).lower()
    app_name = str((apk_data.get("metadata") or {}).get("app_name", "")).lower()
    filename = str((apk_data.get("file_info") or {}).get("filename", "")).lower()
    looks_like_demo = any(token in f"{package} {app_name} {filename}" for token in ("apidemos", "api demos", ".samples", ".sample", ".demo", "debug"))
    if looks_like_demo and not active_iocs and not apk_data.get("asset_inventory", {}).get("suspicious_files"):
        score = min(score, 18)
    return min(score, 100)


def _merge_iocs(existing: List[Dict[str, Any]], new: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    merged: Dict[tuple, Dict[str, Any]] = {}
    order = []
    for item in list(existing) + list(new):
        key = (item.get("type"), item.get("value"))
        if key not in merged:
            clone = dict(item)
            clone["sources"] = list(dict.fromkeys(clone.get("sources") or [_infer_source(clone)]))
            merged[key] = clone
            order.append(key)
            continue
        target = merged[key]
        target["sources"] = list(dict.fromkeys((target.get("sources") or []) + (item.get("sources") or [_infer_source(item)])))
        target["confidence"] = _stronger_confidence(target.get("confidence"), item.get("confidence"))
        target["severity"] = _stronger_severity(target.get("severity"), item.get("severity"))
        target["evidence_reason"] = _merge_reason(target.get("evidence_reason"), item.get("evidence_reason"))
        if not target.get("label") and item.get("label"):
            target["label"] = item["label"]
    return [merged[key] for key in order]


def _prefer_nonempty(primary: Dict[str, Any], secondary: Dict[str, Any]) -> Dict[str, Any]:
    merged = dict(primary or {})
    for key, value in (secondary or {}).items():
        if key not in merged or merged[key] in ("", "N/A", None, 0, "Unknown"):
            merged[key] = value
    return merged


def _rebuild_verdict(result: Dict[str, Any]) -> Dict[str, Any]:
    score = int(result.get("threat_score", 0))
    if score >= 75:
        level = "CRITICAL"
    elif score >= 50:
        level = "HIGH"
    elif score >= 25:
        level = "SUSPICIOUS"
    else:
        level = "LOW"

    reasons = list((result.get("verdict") or {}).get("reasons") or [])
    local_info = result.get("local_analysis") or {}
    if local_info.get("lead_count"):
        reasons.append(f"{local_info['lead_count']} local communication/investigation lead(s)")
    if local_info.get("score", 0) >= 50:
        reasons.append(f"local unpack/static analysis score {local_info['score']}/100")
    if result.get("asset_inventory", {}).get("suspicious_files"):
        reasons.append("embedded payloads or hidden assets present")
    return {"level": level, "score": score, "reasons": list(dict.fromkeys(reasons))[:6]}


def _infer_source(item: Dict[str, Any]) -> str:
    reason = str(item.get("evidence_reason") or "")
    if "VirusTotal" in reason:
        return "VirusTotal"
    if "Hybrid" in reason:
        return "Hybrid Analysis"
    return "Local"


def _merge_reason(a: Any, b: Any) -> str:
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
