"""
Local AI adjudication and briefing helper.

Uses a local HTTP LLM runtime to:
  - review scanner output for false positives / benign patterns
  - produce a calibrated final score and verdict
  - synthesize briefing text for investigators

This module is intentionally provider-agnostic at the UI layer.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional

import requests


DEFAULT_BASE_URL = "http://127.0.0.1:11434"
DEFAULT_MODEL = "llama3.2:3b"
DEFAULT_AUTOSTART = True

_RUNTIME_LOCK = threading.Lock()
_LAST_BOOTSTRAP_ATTEMPT = 0.0
_PULLING_MODELS: Dict[str, float] = {}
log = logging.getLogger(__name__)


def local_ai_enabled() -> bool:
    return os.environ.get("LOCAL_AI_ENABLED", "1").strip().lower() not in {"0", "false", "no"}


def local_ai_autostart() -> bool:
    value = os.environ.get("LOCAL_AI_AUTOSTART", "1").strip().lower()
    if value in {"0", "false", "no"}:
        return False
    return DEFAULT_AUTOSTART


def adjudicate_analysis(result: Dict[str, Any], timeout_seconds: int = 90) -> Dict[str, Any]:
    if not local_ai_enabled():
        return {"status": "disabled"}

    client = LocalAIClient(
        os.environ.get("LOCAL_AI_BASE_URL", DEFAULT_BASE_URL).strip() or DEFAULT_BASE_URL,
        os.environ.get("LOCAL_AI_MODEL", DEFAULT_MODEL).strip() or DEFAULT_MODEL,
    )
    if not client.is_available():
        return {"status": "unavailable"}

    prompt = _adjudication_prompt(result)
    payload = client.generate_json(prompt, timeout_seconds=timeout_seconds, num_predict=240)
    if not payload:
        compact_prompt = _adjudication_prompt(result, compact=True)
        payload = client.generate_json(compact_prompt, timeout_seconds=max(45, timeout_seconds), num_predict=180)
    if not payload:
        return {"status": "error", "error": "Local AI adjudication timed out or returned no JSON"}

    review = _normalize_review(payload, result)
    review["raw_model_payload"] = payload
    apply_adjudication(result, review)
    return review


def generate_briefing_text(
    analysis: Optional[Dict[str, Any]],
    case_data: Optional[Dict[str, Any]],
    style: str = "field",
    timeout_seconds: int = 45,
) -> Dict[str, Any]:
    if not local_ai_enabled():
        return {"status": "disabled"}

    client = LocalAIClient(
        os.environ.get("LOCAL_AI_BASE_URL", DEFAULT_BASE_URL).strip() or DEFAULT_BASE_URL,
        os.environ.get("LOCAL_AI_MODEL", DEFAULT_MODEL).strip() or DEFAULT_MODEL,
    )
    if not client.is_available():
        return {"status": "unavailable"}

    prompt = _briefing_prompt(analysis, case_data, style)
    payload = client.generate_json(prompt, timeout_seconds=timeout_seconds, num_predict=500)
    if not payload:
        return {"status": "error", "error": "No JSON response from local AI"}

    text = str(payload.get("brief_text") or "").strip()
    if not text:
        return {"status": "error", "error": "Empty briefing text from local AI"}
    highlights = payload.get("highlights") if isinstance(payload.get("highlights"), list) else []
    return {"status": "ok", "text": text, "highlights": highlights[:8]}


def apply_adjudication(result: Dict[str, Any], review: Dict[str, Any]) -> None:
    result["ai_review"] = review
    result["threat_score"] = int(review.get("final_score", result.get("threat_score", 0)) or 0)
    result["verdict"] = {
        "level": review.get("final_verdict", result.get("verdict", {}).get("level", "LOW")),
        "score": result["threat_score"],
        "reasons": review.get("final_reasons") or result.get("verdict", {}).get("reasons", []),
    }
    result.setdefault("metadata", {})
    result["metadata"]["adjudication_confidence"] = review.get("confidence", "medium")
    result["metadata"]["adjudication_summary"] = review.get("brief_summary", "")
    result.setdefault("tool_results", []).append({
        "name": "ai_adjudication",
        "status": "ok",
        "summary": {
            "final_score": result["threat_score"],
            "final_verdict": result["verdict"]["level"],
            "confidence": review.get("confidence", "medium"),
            "false_positive_count": len(review.get("false_positive_notes") or []),
            "benign_signal_count": len(review.get("benign_signals") or []),
            "malicious_signal_count": len(review.get("malicious_signals") or []),
        },
        "findings": [],
    })


def enforce_post_adjudication_sanity(result: Dict[str, Any]) -> None:
    """Final deterministic sanity guard after AI review has been applied."""
    if _demo_sample_provider_clean(result):
        _force_benign_override(result, summary="Provider-clean demo/sample override applied")
        return
    if _hybrid_static_only_false_positive(result):
        _force_benign_override(result, summary="Static-only provider false-positive override applied")
        return
    if _vt_clean_no_strong_iocs(result):
        _force_benign_override(result, summary="VirusTotal-clean override applied")


def _force_benign_override(result: Dict[str, Any], summary: str) -> None:
    result["threat_score"] = min(int(result.get("threat_score", 100) or 100), 12)
    result["verdict"] = {
        "level": "LOW",
        "score": result["threat_score"],
        "reasons": [summary],
    }
    result.setdefault("metadata", {})
    result["metadata"]["adjudication_summary"] = summary
    review = result.get("ai_review") if isinstance(result.get("ai_review"), dict) else {}
    review.update({
        "status": "ok",
        "final_score": result["threat_score"],
        "final_verdict": "LOW",
        "brief_summary": summary,
        "confidence": review.get("confidence") or "high",
        "final_reasons": [summary],
    })
    result["ai_review"] = review


class LocalAIClient:
    def __init__(self, base_url: str, model: str):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.session = requests.Session()

    def is_available(self) -> bool:
        self.ensure_runtime()
        try:
            resp = self.session.get(f"{self.base_url}/api/tags", timeout=(2, 4))
            if not resp.ok:
                return False
            data = resp.json()
            names = [m.get("name", "") for m in data.get("models", []) if isinstance(m, dict)]
            return any(name == self.model or name.startswith(f"{self.model}:") for name in names) or any(name.startswith(self.model) for name in names)
        except Exception:
            return False

    def ensure_runtime(self) -> None:
        global _LAST_BOOTSTRAP_ATTEMPT
        if not local_ai_autostart():
            return
        if self._daemon_up():
            self._ensure_model_pull()
            return

        now = time.time()
        if now - _LAST_BOOTSTRAP_ATTEMPT < 6:
            return

        with _RUNTIME_LOCK:
            now = time.time()
            if now - _LAST_BOOTSTRAP_ATTEMPT < 6:
                return
            _LAST_BOOTSTRAP_ATTEMPT = now
            binary = shutil.which("ollama")
            if not binary:
                return
            try:
                env = dict(os.environ)
                env.setdefault("OLLAMA_ORIGINS", "*")
                subprocess.Popen(
                    [binary, "serve"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    stdin=subprocess.DEVNULL,
                    start_new_session=True,
                    env=env,
                )
            except Exception:
                return

        for _ in range(12):
            if self._daemon_up():
                break
            time.sleep(0.5)
        if self._daemon_up():
            self._ensure_model_pull()

    def generate_json(self, prompt: str, timeout_seconds: int = 45, num_predict: int = 240) -> Optional[Dict[str, Any]]:
        payload = {
            "model": self.model,
            "prompt": prompt,
            "stream": False,
            "format": "json",
            "options": {
                "temperature": 0.1,
                "num_predict": num_predict,
            },
        }
        try:
            resp = self.session.post(f"{self.base_url}/api/generate", json=payload, timeout=(5, timeout_seconds))
            resp.raise_for_status()
            raw = resp.json().get("response", "")
            parsed = _extract_json(raw)
            if not parsed:
                log.warning("Local AI returned non-JSON or unparsable output: %s", str(raw)[:500])
            return parsed
        except Exception as exc:
            log.exception("Local AI generation failed: %s", exc)
            return None

    def _daemon_up(self) -> bool:
        try:
            resp = self.session.get(f"{self.base_url}/api/tags", timeout=(1.5, 2.5))
            return bool(resp.ok)
        except Exception:
            return False

    def _ensure_model_pull(self) -> None:
        if self._model_present():
            return
        binary = shutil.which("ollama")
        if not binary:
            return
        now = time.time()
        with _RUNTIME_LOCK:
            last_attempt = _PULLING_MODELS.get(self.model, 0.0)
            if now - last_attempt < 300:
                return
            _PULLING_MODELS[self.model] = now
        try:
            subprocess.Popen(
                [binary, "pull", self.model],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
                start_new_session=True,
                env=dict(os.environ),
            )
        except Exception:
            with _RUNTIME_LOCK:
                _PULLING_MODELS.pop(self.model, None)

    def _model_present(self) -> bool:
        try:
            resp = self.session.get(f"{self.base_url}/api/tags", timeout=(2, 4))
            if not resp.ok:
                return False
            data = resp.json()
            names = [m.get("name", "") for m in data.get("models", []) if isinstance(m, dict)]
            if any(name == self.model or name.startswith(f"{self.model}:") for name in names):
                with _RUNTIME_LOCK:
                    _PULLING_MODELS.pop(self.model, None)
                return True
            if any(name.startswith(self.model) for name in names):
                with _RUNTIME_LOCK:
                    _PULLING_MODELS.pop(self.model, None)
                return True
            return False
        except Exception:
            return False


def _adjudication_prompt(result: Dict[str, Any], compact: bool = False) -> str:
    context = _compact_analysis_context(result, compact=compact)
    return (
        "You are a malware analysis adjudicator. Review scanner output carefully.\n"
        "You are the final decision-maker after provider analysis has completed.\n"
        "Your job is to reduce false positives on benign/test/demo samples while preserving truly dangerous findings.\n"
        "Do NOT trust any preliminary app score or preliminary verdict. Make your own decision from provider evidence, corroborated runtime behavior, and high-confidence IOCs.\n"
        "Treat test/dummy/example strings, harmless demo permissions, SDK/analytics URLs, and non-exploitable components as benign unless evidence strongly correlates them with malicious runtime behavior.\n"
        "Capability-only signals like SMS permission, device admin, accessibility, notification access, network libraries, or embedded sample assets are not enough by themselves to call something malicious.\n"
        "Place the most weight on: VirusTotal malicious/suspicious counts, explicit provider verdicts, compromised hosts, malicious/suspicious sandbox signatures, strong active C2 IOCs, and corroborated hostile runtime destinations.\n"
        "If strong malicious evidence exists, keep the score high.\n"
        "Return ONLY valid JSON with this schema:\n"
        "{"
        "\"final_score\": int 0-100, "
        "\"final_verdict\": \"LOW|SUSPICIOUS|HIGH|CRITICAL\", "
        "\"confidence\": \"low|medium|high\", "
        "\"brief_summary\": string, "
        "\"false_positive_notes\": [string], "
        "\"benign_signals\": [string], "
        "\"malicious_signals\": [string], "
        "\"recommended_actions\": [string], "
        "\"final_reasons\": [string]"
        "}\n\n"
        f"Analysis context:\n{json.dumps(context, ensure_ascii=True)}"
    )


def _briefing_prompt(analysis: Optional[Dict[str, Any]], case_data: Optional[Dict[str, Any]], style: str) -> str:
    context = {
        "style": style,
        "case": {
            "case_number": (case_data or {}).get("case_number", ""),
            "title": (case_data or {}).get("title", ""),
            "status": (case_data or {}).get("status", ""),
            "notes": ((case_data or {}).get("notes") or "")[:1200],
        },
        "analysis": _compact_analysis_context(analysis or {}),
    }
    return (
        "You are writing an investigator-facing cybercrime briefing.\n"
        "Be concise, factual, and operational. Do not mention internal AI or tooling.\n"
        "Return ONLY valid JSON with this schema:\n"
        "{"
        "\"brief_text\": string, "
        "\"highlights\": [string]"
        "}\n\n"
        f"Context:\n{json.dumps(context, ensure_ascii=True)}"
    )


def _compact_analysis_context(result: Dict[str, Any], compact: bool = False) -> Dict[str, Any]:
    iocs = result.get("lead_corroboration") or _derive_lead_corroboration(result.get("iocs") or [])
    package = str(result.get("metadata", {}).get("package", "") or "").lower()
    app_name = str(result.get("metadata", {}).get("app_name", "") or "").lower()
    combined_name = f"{package} {app_name}"
    demo_tokens = ("apidemos", "api demos", ".samples", ".sample", ".demo", "debug", "test")
    confidence_breakdown = {
        key: len([ioc for ioc in (result.get("iocs") or []) if ioc.get("confidence") == key])
        for key in ("active", "suspicious", "artifact", "unknown", "test")
    }
    type_breakdown: Dict[str, int] = {}
    for ioc in result.get("iocs") or []:
        ioc_type = str(ioc.get("type") or "unknown")
        type_breakdown[ioc_type] = type_breakdown.get(ioc_type, 0) + 1
    type_breakdown = dict(sorted(type_breakdown.items(), key=lambda item: (-item[1], item[0]))[:12])
    tool_results = result.get("tool_results") or []
    tool_health = [
        {
            "name": tool.get("name", ""),
            "status": tool.get("status", ""),
            "error": str(tool.get("error", "") or "")[:160],
        }
        for tool in tool_results[: (6 if compact else 10)]
    ]
    vt_static = _tool_summary_by_name(tool_results, "virustotal_static_multiscan")
    hybrid_summary = _tool_summary_by_name(tool_results, "hybrid_analysis")
    filtered_indicators = _ai_relevant_indicators(result)[: (6 if compact else 10)]
    filtered_leads = _ai_relevant_leads(iocs)[: (8 if compact else 12)]
    filtered_network = _ai_relevant_network_flows(result)[: (6 if compact else 10)]
    context = {
        "filename": result.get("file_info", {}).get("filename", ""),
        "analysis_kind": result.get("analysis_kind", ""),
        "providers": result.get("providers") or [],
        "provider_warnings": (result.get("provider_warnings") or [])[: (3 if compact else 6)],
        "decision_note": "Treat provider verdicts and corroborated runtime evidence as primary. Treat capability-only local findings as secondary unless corroborated.",
        "metadata": {
            "file_type": result.get("metadata", {}).get("file_type", ""),
            "package": result.get("metadata", {}).get("package", ""),
            "app_name": result.get("metadata", {}).get("app_name", ""),
            "vt_verdict": result.get("metadata", {}).get("threat_verdict", ""),
            "hybrid_verdict": result.get("metadata", {}).get("hybrid_verdict", ""),
            "meaningful_name": result.get("metadata", {}).get("meaningful_name", ""),
        },
        "provider_evidence": {
            "virustotal": {
                "malicious": int(vt_static.get("malicious", 0) or 0),
                "suspicious": int(vt_static.get("suspicious", 0) or 0),
                "harmless": int(vt_static.get("harmless", 0) or 0),
                "undetected": int(vt_static.get("undetected", 0) or 0),
                "threat_verdict": result.get("metadata", {}).get("threat_verdict", ""),
            },
            "hybrid_analysis": {
                "verdict": hybrid_summary.get("verdict", ""),
                "threat_score": int(hybrid_summary.get("threat_score", 0) or 0),
                "compromised_hosts": int(hybrid_summary.get("compromised_hosts", 0) or 0),
                "total_signatures": int(hybrid_summary.get("total_signatures", 0) or 0),
                "total_network_connections": int(hybrid_summary.get("total_network_connections", 0) or 0),
            },
        },
        "dangerous_permissions": [p.get("short") for p in (result.get("dangerous_permissions") or [])[:10]],
        "permission_count": len(result.get("permissions") or []),
        "dangerous_permission_count": len(result.get("dangerous_permissions") or []),
        "top_indicators": filtered_indicators,
        "top_leads": filtered_leads,
        "ioc_confidence_breakdown": confidence_breakdown,
        "ioc_type_breakdown": type_breakdown,
        "network_flow_count": len(filtered_network),
        "network_destinations": filtered_network,
        "hybrid_network_connections": int((result.get("hybrid_analysis") or {}).get("network_connections", 0) or 0),
        "hybrid_contacted_hosts": (result.get("hybrid_analysis") or {}).get("contacted_hosts", [])[: (4 if compact else 8)],
        "local_score": int((result.get("local_analysis") or {}).get("score", 0) or 0),
        "tool_health": tool_health,
        "demo_likelihood": any(token in combined_name for token in demo_tokens),
        "has_runtime_corroboration": bool(int((result.get("hybrid_analysis") or {}).get("network_connections", 0) or 0) or len(result.get("network_flows") or [])),
    }
    if compact:
        context["decision_focus"] = [
            "Malicious or suspicious provider verdicts",
            "VirusTotal malicious and suspicious counts",
            "Compromised hosts or runtime network destinations",
            "Strong active IOCs such as Telegram, Discord webhook, ngrok, UPI, crypto wallet, SMS forwarding, or custom C2",
            "Whether this looks like a benign demo, sample, tutorial, or test artifact",
        ]
    return context


def _normalize_review(payload: Dict[str, Any], result: Dict[str, Any]) -> Dict[str, Any]:
    raw_score = int(payload.get("final_score", result.get("threat_score", 0)) or 0)
    base = int(result.get("threat_score", 0) or 0)
    final_score = _bounded_score(raw_score, base, result)
    score_verdict = _verdict_from_score(final_score)
    final_verdict = str(payload.get("final_verdict") or score_verdict).upper()
    if final_verdict not in {"LOW", "SUSPICIOUS", "HIGH", "CRITICAL"}:
        final_verdict = score_verdict
    if _verdict_rank(final_verdict) != _verdict_rank(score_verdict):
        final_verdict = score_verdict
    reasons = [str(x).strip() for x in (payload.get("final_reasons") or []) if str(x).strip()]
    if not reasons:
        reasons = list((result.get("verdict") or {}).get("reasons") or [])
    return {
        "status": "ok",
        "final_score": final_score,
        "final_verdict": final_verdict,
        "confidence": str(payload.get("confidence") or "medium").lower(),
        "brief_summary": str(payload.get("brief_summary") or "").strip(),
        "false_positive_notes": _clean_list(payload.get("false_positive_notes")),
        "benign_signals": _clean_list(payload.get("benign_signals")),
        "malicious_signals": _clean_list(payload.get("malicious_signals")),
        "recommended_actions": _clean_list(payload.get("recommended_actions")),
        "final_reasons": reasons[:8],
    }


def _bounded_score(candidate: int, base: int, result: Dict[str, Any]) -> int:
    candidate = max(0, min(100, int(candidate)))
    if _demo_sample_provider_clean(result):
        log.info(
            "AI demo-sample override applied — filename=%s base=%s candidate=%s",
            ((result.get("file_info") or {}).get("filename") or (result.get("metadata") or {}).get("meaningful_name") or ""),
            base,
            candidate,
        )
        return min(candidate, 12)
    if _hybrid_static_only_false_positive(result):
        log.info(
            "AI static-only false-positive override applied — filename=%s base=%s candidate=%s",
            ((result.get("file_info") or {}).get("filename") or (result.get("metadata") or {}).get("meaningful_name") or ""),
            base,
            candidate,
        )
        return min(candidate, 14)
    if _vt_clean_no_strong_iocs(result):
        log.info(
            "AI VT-clean override applied — filename=%s base=%s candidate=%s",
            ((result.get("file_info") or {}).get("filename") or (result.get("metadata") or {}).get("meaningful_name") or ""),
            base,
            candidate,
        )
        return min(candidate, 18)
    if _should_cap_false_positive(result):
        log.info(
            "AI false-positive cap applied — filename=%s base=%s candidate=%s",
            ((result.get("file_info") or {}).get("filename") or (result.get("metadata") or {}).get("meaningful_name") or ""),
            base,
            candidate,
        )
        return min(candidate, 18)
    strong_runtime = any(
        ioc.get("type") in {"telegram_token", "discord_webhook", "upi_address", "crypto_wallet"}
        and ioc.get("confidence") == "active"
        for ioc in (result.get("iocs") or [])
    )
    hybrid_bad = str(result.get("metadata", {}).get("hybrid_verdict", "")).upper()
    vt_bad = str(result.get("metadata", {}).get("threat_verdict", "")).upper()
    if strong_runtime or "MALICIOUS" in hybrid_bad or vt_bad == "VERDICT_MALICIOUS":
        return max(candidate, min(base, 70))
    return candidate


def _should_cap_false_positive(result: Dict[str, Any]) -> bool:
    meta = result.get("metadata", {}) or {}
    file_info = result.get("file_info", {}) or {}
    combined_name = " ".join(
        str(x or "").lower()
        for x in (
            meta.get("package"),
            meta.get("app_name"),
            meta.get("meaningful_name"),
            file_info.get("filename"),
        )
    )
    looks_like_demo = any(token in combined_name for token in ("apidemos", "api demos", ".samples", ".sample", ".demo", "debug"))
    if not looks_like_demo:
        return False

    vt_bad = str(meta.get("threat_verdict", "")).upper()
    hybrid_bad = str(meta.get("hybrid_verdict", "")).upper()
    if vt_bad in {"VERDICT_MALICIOUS", "VERDICT_SUSPICIOUS"}:
        return False
    if "MALICIOUS" in hybrid_bad or "SUSPICIOUS" in hybrid_bad:
        return False

    strong_ioc_types = {
        "telegram_token", "discord_webhook", "firebase_rtdb", "ngrok_tunnel",
        "pastebin_raw", "github_raw", "smsto_scheme", "whatsapp_forward",
        "upi_address", "crypto_wallet",
    }
    for ioc in (result.get("iocs") or []):
        if ioc.get("type") in strong_ioc_types and ioc.get("confidence") in {"active", "suspicious"}:
            return False

    for ind in (result.get("threat_indicators") or []):
        if ind.get("type") in {"ZIP_TAMPERING", "HEADER_DISCREPANCY", "MANIFEST_TAMPERING", "SUSPICIOUS_NATIVE_LIB"}:
            return False

    for tool in (result.get("tool_results") or []):
        if tool.get("name") == "virustotal_static_multiscan":
            summary = tool.get("summary") or {}
            if int(summary.get("malicious", 0) or 0) or int(summary.get("suspicious", 0) or 0):
                return False
        if tool.get("name") == "hybrid_analysis":
            summary = tool.get("summary") or {}
            if int(summary.get("compromised_hosts", 0) or 0) or int(summary.get("total_signatures", 0) or 0) >= 3:
                return False
            verdict = str(summary.get("verdict") or "").upper()
            if "MALICIOUS" in verdict or "SUSPICIOUS" in verdict:
                return False

    dangerous_permissions = result.get("dangerous_permissions") or []
    high_impact_perm_count = sum(
        1 for perm in dangerous_permissions
        if str(perm.get("permission") or "") in {
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.SEND_SMS",
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
            "android.permission.BIND_DEVICE_ADMIN",
        }
    )
    if high_impact_perm_count and not any(
        ioc.get("type") in strong_ioc_types and ioc.get("confidence") in {"active", "suspicious"}
        for ioc in (result.get("iocs") or [])
    ):
        return True

    return True


def _demo_sample_provider_clean(result: Dict[str, Any]) -> bool:
    meta = result.get("metadata", {}) or {}
    file_info = result.get("file_info", {}) or {}
    combined_name = " ".join(
        str(x or "").lower()
        for x in (
            meta.get("package"),
            meta.get("app_name"),
            meta.get("meaningful_name"),
            file_info.get("filename"),
        )
    )
    if not any(token in combined_name for token in ("apidemos", "api demos", ".samples", ".sample", ".demo", "debug", "example", "tutorial")):
        return False

    vt_bad = str(meta.get("threat_verdict", "")).upper()
    if vt_bad in {"VERDICT_MALICIOUS", "VERDICT_SUSPICIOUS"}:
        return False

    vt_static = _tool_summary_by_name(result.get("tool_results") or [], "virustotal_static_multiscan")
    if int(vt_static.get("malicious", 0) or 0) or int(vt_static.get("suspicious", 0) or 0):
        return False

    hybrid_summary = _tool_summary_by_name(result.get("tool_results") or [], "hybrid_analysis")
    if int(hybrid_summary.get("compromised_hosts", 0) or 0):
        return False

    return True


def _vt_clean_no_strong_iocs(result: Dict[str, Any]) -> bool:
    meta = result.get("metadata", {}) or {}
    vt_bad = str(meta.get("threat_verdict", "")).upper()
    if vt_bad in {"VERDICT_MALICIOUS", "VERDICT_SUSPICIOUS"}:
        return False

    vt_static = _tool_summary_by_name(result.get("tool_results") or [], "virustotal_static_multiscan")
    if int(vt_static.get("malicious", 0) or 0) or int(vt_static.get("suspicious", 0) or 0):
        return False

    if _has_strong_active_iocs(result):
        return False

    hybrid_summary = _tool_summary_by_name(result.get("tool_results") or [], "hybrid_analysis")
    if int(hybrid_summary.get("compromised_hosts", 0) or 0):
        return False

    return True


def _hybrid_static_only_false_positive(result: Dict[str, Any]) -> bool:
    meta = result.get("metadata", {}) or {}
    tool_results = result.get("tool_results") or []
    vt_static = _tool_summary_by_name(tool_results, "virustotal_static_multiscan")
    hybrid_summary = _tool_summary_by_name(tool_results, "hybrid_analysis")

    vt_mal = int(vt_static.get("malicious", 0) or 0)
    vt_susp = int(vt_static.get("suspicious", 0) or 0)
    if vt_susp or vt_mal > 2:
        return False

    hybrid_verdict = str(hybrid_summary.get("verdict") or meta.get("hybrid_verdict") or "").lower()
    hybrid_env = str(hybrid_summary.get("environment_description") or "").lower()
    hybrid_score = int(hybrid_summary.get("threat_score", 0) or 0)
    hybrid_net = int(hybrid_summary.get("total_network_connections", 0) or 0)
    hybrid_compromised = int(hybrid_summary.get("compromised_hosts", 0) or 0)
    hybrid_hosts = hybrid_summary.get("hosts") or []
    hybrid_domains = hybrid_summary.get("domains") or []
    runtime_flows = result.get("network_flows") or []

    if "malicious" not in hybrid_verdict and hybrid_score < 75:
        return False
    if hybrid_compromised or hybrid_net or runtime_flows:
        return False
    if hybrid_hosts or hybrid_domains:
        return False
    if hybrid_env and "static analysis" not in hybrid_env:
        return False
    if _has_strong_active_iocs(result):
        return False

    strong_indicator_types = {
        "TELEGRAM_BOT_TOKEN",
        "DISCORD_WEBHOOK",
        "UPI_ADDRESS",
        "CRYPTO_WALLET",
        "SMISHING_LINK",
        "C2_DOMAIN",
        "C2_IP",
        "DGA_DOMAIN",
    }
    if any(str(ind.get("type") or "").upper() in strong_indicator_types for ind in (result.get("threat_indicators") or [])):
        return False

    lead_values = " ".join(
        str(ioc.get("value") or "").lower()
        for ioc in (result.get("iocs") or [])
        if ioc.get("confidence") in {"active", "suspicious"}
    )
    if any(token in lead_values for token in ("api.telegram.org", "discord.com/api/webhooks", "wa.me/", "smsto:", "t.me/", "ngrok")):
        return False

    return True


def _has_strong_active_iocs(result: Dict[str, Any]) -> bool:
    strong_ioc_types = {
        "telegram_token", "discord_webhook", "firebase_rtdb", "ngrok_tunnel",
        "pastebin_raw", "github_raw", "smsto_scheme", "whatsapp_forward",
        "upi_address", "crypto_wallet",
    }
    return any(
        ioc.get("type") in strong_ioc_types and ioc.get("confidence") == "active"
        for ioc in (result.get("iocs") or [])
    )


def _tool_summary_by_name(tool_results: List[Dict[str, Any]], name: str) -> Dict[str, Any]:
    for tool in tool_results or []:
        if tool.get("name") == name:
            summary = tool.get("summary")
            return summary if isinstance(summary, dict) else {}
    return {}


def _ai_relevant_indicators(result: Dict[str, Any]) -> List[Dict[str, str]]:
    provider_strong_types = {
        "VT_SANDBOX_VERDICT", "VT_YARA", "VT_SIGMA", "VT_DYNAMIC_NETWORK", "VT_DROPPED_FILES",
        "HA_VERDICT", "HA_RUNTIME_NETWORK", "HA_MITRE", "HA_SIGNATURE",
        "ZIP_TAMPERING", "HEADER_DISCREPANCY", "MANIFEST_TAMPERING", "SUSPICIOUS_NATIVE_LIB",
    }
    local_capability_only = {
        "SMS_INTERCEPTION", "SMS_FORWARD", "SMS_BROADCAST_RECEIVER",
        "ACCESSIBILITY_ABUSE", "DEVICE_ADMIN", "NOTIFICATION_STEAL",
        "BOOT_PERSISTENCE", "OVERLAY_ATTACK", "CUSTOM_URL_SCHEME", "DEX_PATTERN",
        "OBFUSCATED_CODE", "HEAVY_MULTIDEX",
    }
    out: List[Dict[str, str]] = []
    for ind in result.get("threat_indicators") or []:
        ind_type = str(ind.get("type") or "")
        if ind_type in local_capability_only and not _has_explicit_provider_malice(result):
            continue
        if ind_type == "HIDDEN_PAYLOAD" and _looks_like_demo_asset_indicator(ind):
            continue
        if ind_type in provider_strong_types or ind_type not in local_capability_only:
            out.append({
                "type": ind_type,
                "label": str(ind.get("label") or ""),
                "detail": str(ind.get("detail") or "")[:220],
                "severity": str(ind.get("severity") or ""),
            })
    return out[:12]


def _ai_relevant_leads(iocs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    strong_types = {
        "telegram_token", "discord_webhook", "firebase_rtdb", "ngrok_tunnel",
        "pastebin_raw", "github_raw", "smsto_scheme", "whatsapp_forward",
        "upi_address", "crypto_wallet",
    }
    out: List[Dict[str, Any]] = []
    for item in iocs:
        if item.get("type") in strong_types or item.get("confidence") in {"active", "suspicious"}:
            out.append({
                "label": item.get("label", ""),
                "value": item.get("value", ""),
                "confidence": item.get("confidence", ""),
                "severity": item.get("severity", ""),
                "sources": item.get("sources", []),
            })
    return out[:16]


def _ai_relevant_network_flows(result: Dict[str, Any]) -> List[Dict[str, Any]]:
    flows = []
    for flow in result.get("network_flows") or []:
        severity = str(flow.get("severity") or "").upper()
        if severity not in {"HIGH", "CRITICAL"}:
            continue
        flows.append({
            "type": flow.get("destination_type", ""),
            "destination": flow.get("destination", ""),
            "severity": severity,
        })
    return flows[:12]


def _looks_like_demo_asset_indicator(ind: Dict[str, Any]) -> bool:
    text = f"{ind.get('label', '')} {ind.get('detail', '')}".lower()
    return any(token in text for token in ("sample", "samples", "demo", "debug", "test", "example", "hello", "tutorial"))


def _has_explicit_provider_malice(result: Dict[str, Any]) -> bool:
    meta = result.get("metadata", {}) or {}
    vt_bad = str(meta.get("threat_verdict", "")).upper()
    hybrid_bad = str(meta.get("hybrid_verdict", "")).upper()
    if vt_bad in {"VERDICT_MALICIOUS", "VERDICT_SUSPICIOUS"}:
        return True
    if "MALICIOUS" in hybrid_bad or "SUSPICIOUS" in hybrid_bad:
        return True
    for tool in result.get("tool_results") or []:
        if tool.get("name") == "virustotal_static_multiscan":
            summary = tool.get("summary") or {}
            if int(summary.get("malicious", 0) or 0) or int(summary.get("suspicious", 0) or 0):
                return True
        if tool.get("name") == "hybrid_analysis":
            summary = tool.get("summary") or {}
            if int(summary.get("compromised_hosts", 0) or 0) or int(summary.get("total_signatures", 0) or 0) >= 3:
                return True
    return False


def _verdict_from_score(score: int) -> str:
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "SUSPICIOUS"
    return "LOW"


def _verdict_rank(verdict: str) -> int:
    order = {"LOW": 0, "SUSPICIOUS": 1, "HIGH": 2, "CRITICAL": 3}
    return order.get(str(verdict or "").upper(), 0)


def _extract_json(raw: str) -> Optional[Dict[str, Any]]:
    text = str(raw or "").strip()
    if not text:
        return None
    if text.startswith("```"):
        text = text.strip("`")
        if text.lower().startswith("json"):
            text = text[4:].strip()
    try:
        return json.loads(text)
    except Exception:
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end != -1 and end > start:
            try:
                return json.loads(text[start:end + 1])
            except Exception:
                return None
    return None


def _clean_list(value: Any) -> List[str]:
    if not isinstance(value, list):
        return []
    return [str(item).strip() for item in value if str(item).strip()][:8]


def _derive_lead_corroboration(iocs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out = []
    for ioc in iocs[:20]:
        val = str(ioc.get("value") or "").strip()
        if not val:
            continue
        out.append({
            "label": ioc.get("label") or ioc.get("type") or "Lead",
            "value": val,
            "confidence": ioc.get("confidence", "unknown"),
            "severity": ioc.get("severity", "LOW"),
            "sources": ioc.get("sources") or [_infer_source(ioc)],
        })
    return out


def _infer_source(ioc: Dict[str, Any]) -> str:
    reason = str(ioc.get("evidence_reason") or "")
    if "VirusTotal" in reason:
        return "VirusTotal"
    if "Hybrid" in reason:
        return "Hybrid Analysis"
    return "Local"
