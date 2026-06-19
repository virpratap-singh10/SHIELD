"""
file_analyzer.py
────────────────
Static triage for non-APK malware containers and suspicious documents.

This module never executes uploaded files. It inspects bytes, archive
structure, Office XML, PE headers/import strings, and printable strings.
"""

import hashlib
import mimetypes
import os
import re
import zipfile
from typing import Any, Dict, List

from analyzer.apk_analyzer import extract_printable_strings

try:
    import pefile
except Exception:
    pefile = None

try:
    from oletools.olevba import VBA_Parser
except Exception:
    VBA_Parser = None


TEST_ARTIFACT_RE = re.compile(
    r"\b(test|dummy|fake|sample|example|mock|placeholder|demo|localhost|"
    r"do not use|not real|invalid|staging|debug)\b",
    re.IGNORECASE,
)

SUSPICIOUS_SCRIPT_EXTS = {
    ".js", ".jse", ".vbs", ".vbe", ".ps1", ".bat", ".cmd", ".hta", ".wsf",
    ".lnk", ".url", ".scr", ".dll", ".exe", ".msi", ".jar", ".apk",
}


def analyze_general_file(path: str, original_name: str | None = None) -> Dict[str, Any]:
    filename = original_name or os.path.basename(path)
    ext = os.path.splitext(filename)[1].lower()
    data = _read_limited(path, 25 * 1024 * 1024)
    strings = extract_printable_strings(data)
    file_info = {
        "filename": filename,
        "size_bytes": os.path.getsize(path),
        "size_human": _human_size(os.path.getsize(path)),
        "hashes": compute_hashes(path),
        "extension": ext or "none",
        "mime_guess": mimetypes.guess_type(filename)[0] or "application/octet-stream",
    }

    result: Dict[str, Any] = {
        "status": "ok",
        "analysis_kind": "generic_file",
        "file_info": file_info,
        "metadata": {
            "file_type": _detect_file_type(path, filename, data),
            "app_name": filename,
            "package": "N/A",
            "version_name": "N/A",
            "version_code": "N/A",
            "min_sdk": "N/A",
            "target_sdk": "N/A",
            "certificate": None,
        },
        "permissions": [],
        "dangerous_permissions": [],
        "components": {},
        "intent_filters": [],
        "strings": strings,
        "classes": [],
        "native_libs": [],
        "asset_inventory": {},
        "dex_info": {},
        "cert_info": {},
        "tool_results": [],
        "threat_indicators": [],
        "analysis_stages": ["file_signature", "string_triage"],
        "sandbox_info": "File statically analyzed only; uploaded sample was never executed",
    }

    if zipfile.is_zipfile(path):
        archive = analyze_zip_container(path)
        result["archive_analysis"] = archive
        result["analysis_stages"].append("archive_inventory")
        result["tool_results"].append({
            "name": "archive_inventory",
            "status": "ok",
            "summary": archive,
            "findings": archive.get("findings", []),
        })

        if _looks_like_office_openxml(archive):
            office = analyze_office_openxml(path, archive)
            result["office_analysis"] = office
            result["analysis_stages"].append("office_openxml")
            result["tool_results"].append({
                "name": "office_openxml",
                "status": "ok",
                "summary": office,
                "findings": office.get("findings", []),
            })

    if _looks_like_pe(data, ext):
        pe = analyze_pe_static(path, data, strings)
        result["pe_analysis"] = pe
        result["analysis_stages"].append("pe_static")
        result["tool_results"].append({
            "name": "pe_static",
            "status": "ok",
            "summary": pe,
            "findings": pe.get("findings", []),
        })

    if ext in {".doc", ".xls", ".ppt", ".docm", ".xlsm", ".pptm"} and VBA_Parser is not None:
        ole = analyze_ole_macros(path)
        result["ole_analysis"] = ole
        result["analysis_stages"].append("oletools_macro")
        result["tool_results"].append({
            "name": "oletools_macro",
            "status": "ok",
            "summary": ole,
            "findings": ole.get("findings", []),
        })

    result["threat_indicators"] = _tool_findings_to_indicators(result["tool_results"])
    return result


def classify_file_iocs(iocs: List[Dict[str, Any]], file_result: Dict[str, Any]) -> List[Dict[str, Any]]:
    behavior_tags = set()
    pe = file_result.get("pe_analysis") or {}
    office = file_result.get("office_analysis") or {}
    archive = file_result.get("archive_analysis") or {}
    behavior_tags.update(pe.get("behavior_tags", []))
    behavior_tags.update(office.get("behavior_tags", []))
    behavior_tags.update(archive.get("behavior_tags", []))

    classified = []
    for ioc in iocs:
        item = dict(ioc)
        text = f"{item.get('value', '')} {item.get('context', '')}"
        ioc_type = item.get("type")

        if _is_test_ioc(item):
            confidence = "test"
            role = "artifact"
            reason = "Looks like fake/test/sample data"
        elif ioc_type in {"telegram_token", "discord_webhook", "ngrok_tunnel", "firebase_rtdb"}:
            if behavior_tags & {"network", "powershell", "macro", "process_injection", "downloader"}:
                confidence = "active"
                role = "c2"
                reason = "Endpoint is paired with executable/document behavior"
            else:
                confidence = "suspicious"
                role = "endpoint"
                reason = "Strong endpoint format, but no execution behavior was confirmed"
        elif ioc_type in {"generic_url", "ip_address"}:
            if TEST_ARTIFACT_RE.search(text):
                confidence = "test"
                role = "artifact"
                reason = "Context marks this endpoint as test/fake/sample data"
            elif behavior_tags & {"network", "powershell", "macro", "downloader"}:
                confidence = "suspicious"
                role = "endpoint"
                reason = "Endpoint is paired with network/download-capable behavior"
            else:
                confidence = "artifact"
                role = "artifact"
                reason = "Endpoint literal only; no behavior correlation"
        else:
            confidence = "artifact"
            role = "artifact"
            reason = "Static literal only"

        item["confidence"] = confidence
        item["evidence_role"] = role
        item["evidence_reason"] = reason
        classified.append(item)
    return classified


def compute_general_threat_score(file_result: Dict[str, Any], iocs: List[Dict[str, Any]]) -> int:
    score = 0.0
    active_iocs = [i for i in iocs if i.get("confidence") == "active"]
    suspicious_iocs = [i for i in iocs if i.get("confidence") == "suspicious"]
    indicators = file_result.get("threat_indicators", [])

    indicator_weights = {
        "OFFICE_MACRO": 35,
        "OFFICE_EXTERNAL_LINK": 18,
        "OFFICE_EMBEDDED_OBJECT": 24,
        "PE_SUSPICIOUS_IMPORT": 16,
        "PE_PACKED_OR_OBFUSCATED": 22,
        "PE_POWERSHELL": 28,
        "ARCHIVE_EXECUTABLE_PAYLOAD": 22,
        "ARCHIVE_NESTED_APK": 12,
    }
    for ind in indicators:
        weight = indicator_weights.get(ind.get("type"), 6)
        score += weight

    for ioc in active_iocs:
        score += {"telegram_token": 38, "discord_webhook": 34, "ngrok_tunnel": 22}.get(ioc.get("type"), 12)
    for ioc in suspicious_iocs:
        score += min({"generic_url": 5, "ip_address": 8}.get(ioc.get("type"), 8), 10)

    behavior_tags = _behavior_tags(file_result)
    if active_iocs and behavior_tags & {"network", "macro", "powershell", "downloader"}:
        score += 15
    if {"powershell", "process_injection"} <= behavior_tags:
        score = max(score, 80)
    if {"macro", "network"} <= behavior_tags:
        score = max(score, 78)
    if not active_iocs and not any(ind.get("severity") in {"CRITICAL", "HIGH"} for ind in indicators):
        score = min(score, 24)
    if any(i.get("confidence") == "test" for i in iocs) and not active_iocs:
        score = min(score, 15)

    return max(0, min(int(round(score)), 100))


def build_general_verdict(score: int, file_result: Dict[str, Any], iocs: List[Dict[str, Any]]) -> Dict[str, Any]:
    if score >= 75:
        level = "CRITICAL"
    elif score >= 50:
        level = "HIGH"
    elif score >= 25:
        level = "SUSPICIOUS"
    else:
        level = "LOW"

    reasons = []
    active = [i for i in iocs if i.get("confidence") == "active"]
    test = [i for i in iocs if i.get("confidence") == "test"]
    if active:
        reasons.append(f"{len(active)} behavior-correlated IOC(s)")
    if test:
        reasons.append(f"{len(test)} IOC(s) marked as test/fake data")
    for ind in file_result.get("threat_indicators", [])[:4]:
        reasons.append(ind.get("label", "Static finding"))
    if not reasons:
        reasons.append("no behavior-correlated malware evidence found")
    return {"level": level, "score": score, "reasons": reasons}


def analyze_zip_container(path: str) -> Dict[str, Any]:
    out = {"entries": [], "entry_count": 0, "findings": [], "behavior_tags": []}
    suspicious = []
    nested_apks = []
    with zipfile.ZipFile(path, "r") as z:
        infos = z.infolist()
        out["entry_count"] = len(infos)
        for info in infos[:250]:
            ext = os.path.splitext(info.filename)[1].lower()
            entry = {"filename": info.filename, "size_bytes": info.file_size, "extension": ext}
            out["entries"].append(entry)
            if ext in SUSPICIOUS_SCRIPT_EXTS:
                suspicious.append(info.filename)
            if ext in {".apk", ".apkm", ".xapk"}:
                nested_apks.append(info.filename)
    if suspicious:
        out["findings"].append({
            "type": "ARCHIVE_EXECUTABLE_PAYLOAD",
            "severity": "HIGH",
            "label": "Executable/script payload inside archive",
            "detail": ", ".join(suspicious[:8]),
        })
        out["behavior_tags"].append("downloader")
    if nested_apks:
        out["findings"].append({
            "type": "ARCHIVE_NESTED_APK",
            "severity": "MEDIUM",
            "label": "Nested Android package found",
            "detail": ", ".join(nested_apks[:8]),
        })
    return out


def analyze_office_openxml(path: str, archive: Dict[str, Any]) -> Dict[str, Any]:
    out = {"findings": [], "behavior_tags": []}
    names = [e["filename"] for e in archive.get("entries", [])]
    lower_names = [n.lower() for n in names]
    if any("vbaproject.bin" in n for n in lower_names):
        out["findings"].append({
            "type": "OFFICE_MACRO",
            "severity": "CRITICAL",
            "label": "Office VBA macro project",
            "detail": "Document contains vbaProject.bin",
        })
        out["behavior_tags"].append("macro")
    if any("external" in n or "embeddings/" in n for n in lower_names):
        out["findings"].append({
            "type": "OFFICE_EMBEDDED_OBJECT",
            "severity": "HIGH",
            "label": "Office embedded/external object",
            "detail": "Workbook/document contains external links or embedded objects",
        })
    try:
        with zipfile.ZipFile(path, "r") as z:
            rel_text = "\n".join(
                z.read(n).decode("utf-8", errors="ignore")
                for n in z.namelist()
                if n.endswith(".rels") and z.getinfo(n).file_size < 1024 * 1024
            )
            if "TargetMode=\"External\"" in rel_text or "http://" in rel_text or "https://" in rel_text:
                out["findings"].append({
                    "type": "OFFICE_EXTERNAL_LINK",
                    "severity": "HIGH",
                    "label": "Office external relationship",
                    "detail": "Document references an external URL or remote template",
                })
                out["behavior_tags"].append("network")
    except Exception:
        pass
    return out


def analyze_pe_static(path: str, data: bytes, strings: List[str]) -> Dict[str, Any]:
    joined = "\n".join(strings[:20000]).lower()
    out = {
        "mz_header": data[:2] == b"MZ",
        "findings": [],
        "behavior_tags": [],
    }
    if pefile is not None:
        try:
            pe = pefile.PE(path, fast_load=True)
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
            imports = []
            for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
                dll = entry.dll.decode("utf-8", errors="ignore").lower()
                imports.append(dll)
                for imp in entry.imports[:80]:
                    if imp.name:
                        imports.append(imp.name.decode("utf-8", errors="ignore").lower())
            joined = joined + "\n" + "\n".join(imports)
            out["machine"] = hex(pe.FILE_HEADER.Machine)
            out["section_count"] = pe.FILE_HEADER.NumberOfSections
            out["timestamp"] = pe.FILE_HEADER.TimeDateStamp
        except Exception as exc:
            out["pefile_error"] = f"{type(exc).__name__}: {exc}"
    import_groups = {
        "network": ["wininet.dll", "winhttp.dll", "urlmon.dll", "ws2_32.dll", "internetopen", "urldownloadtofile"],
        "process_injection": ["virtualallocex", "writeprocessmemory", "createremotethread", "ntunmapviewofsection"],
        "persistence": ["regsetvalue", "run\\", "schtasks", "startup"],
        "powershell": ["powershell", "-enc", "frombase64string", "iex "],
    }
    for tag, needles in import_groups.items():
        hits = [n for n in needles if n in joined]
        if hits:
            out["behavior_tags"].append(tag)
            sev = "CRITICAL" if tag in {"process_injection", "powershell"} else "HIGH"
            out["findings"].append({
                "type": "PE_POWERSHELL" if tag == "powershell" else "PE_SUSPICIOUS_IMPORT",
                "severity": sev,
                "label": f"PE {tag.replace('_', ' ')} capability",
                "detail": ", ".join(hits[:8]),
            })
    if _entropy(data[: min(len(data), 2 * 1024 * 1024)]) > 7.2:
        out["findings"].append({
            "type": "PE_PACKED_OR_OBFUSCATED",
            "severity": "HIGH",
            "label": "High entropy executable",
            "detail": "Executable appears packed or encrypted",
        })
    return out


def analyze_ole_macros(path: str) -> Dict[str, Any]:
    out = {"findings": [], "behavior_tags": []}
    try:
        parser = VBA_Parser(path)
        if parser.detect_vba_macros():
            out["findings"].append({
                "type": "OFFICE_MACRO",
                "severity": "CRITICAL",
                "label": "Office VBA macro detected",
                "detail": "oletools detected VBA macro streams",
            })
            out["behavior_tags"].append("macro")
            suspicious = []
            for _, _, _, vba_code in parser.extract_macros():
                lower = vba_code.lower()
                for kw in ("shell", "powershell", "wscript.shell", "createobject", "urldownloadtofile", "http://", "https://"):
                    if kw in lower and kw not in suspicious:
                        suspicious.append(kw)
            if suspicious:
                out["findings"].append({
                    "type": "OFFICE_MACRO_SUSPICIOUS",
                    "severity": "CRITICAL",
                    "label": "Suspicious macro behavior",
                    "detail": ", ".join(suspicious[:10]),
                })
                if any(k in suspicious for k in ("http://", "https://", "urldownloadtofile")):
                    out["behavior_tags"].append("network")
                if "powershell" in suspicious:
                    out["behavior_tags"].append("powershell")
        parser.close()
    except Exception as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"
    return out


def compute_hashes(path: str) -> Dict[str, str]:
    h_md5 = hashlib.md5()
    h_sha1 = hashlib.sha1()
    h_sha256 = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h_md5.update(chunk)
            h_sha1.update(chunk)
            h_sha256.update(chunk)
    return {"md5": h_md5.hexdigest(), "sha1": h_sha1.hexdigest(), "sha256": h_sha256.hexdigest()}


def _tool_findings_to_indicators(tool_results: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    indicators = []
    for tool in tool_results:
        for finding in tool.get("findings", []) or []:
            indicators.append({
                "type": finding.get("type", "STATIC_FINDING"),
                "label": finding.get("label", "Static analyzer finding"),
                "detail": finding.get("detail", tool.get("name", "tool")),
                "severity": finding.get("severity", "LOW"),
            })
    return indicators


def _behavior_tags(file_result: Dict[str, Any]) -> set:
    tags = set()
    for key in ("pe_analysis", "office_analysis", "archive_analysis"):
        tags.update((file_result.get(key) or {}).get("behavior_tags", []))
    return tags


def _is_test_ioc(ioc: Dict[str, Any]) -> bool:
    value = str(ioc.get("value", "")).lower()
    context = str(ioc.get("context", "")).lower()
    if TEST_ARTIFACT_RE.search(f"{value} {context}"):
        return True
    if ioc.get("type") == "ip_address" and value.split(":")[0].startswith(("203.0.113.", "198.51.100.", "192.0.2.")):
        return True
    return any(token in value for token in ("example.", "test.", "dummy.", "fake.", "localhost"))


def _looks_like_pe(data: bytes, ext: str) -> bool:
    return data[:2] == b"MZ" or ext in {".exe", ".dll", ".scr", ".sys", ".msi"}


def _looks_like_office_openxml(archive: Dict[str, Any]) -> bool:
    names = [e["filename"].lower() for e in archive.get("entries", [])]
    return any(n.startswith(("xl/", "word/", "ppt/")) for n in names) or "[content_types].xml" in names


def _detect_file_type(path: str, filename: str, data: bytes) -> str:
    ext = os.path.splitext(filename)[1].lower()
    if data[:2] == b"MZ":
        return "Windows PE executable"
    if zipfile.is_zipfile(path):
        if ext in {".xlsx", ".xlsm", ".docx", ".docm", ".pptx", ".pptm"}:
            return "Office OpenXML document"
        return "ZIP/APKM/XAPK archive"
    if ext in {".xls", ".doc", ".ppt"}:
        return "Legacy OLE Office document"
    if ext in {".js", ".vbs", ".ps1", ".bat", ".cmd", ".hta"}:
        return "Script"
    return mimetypes.guess_type(filename)[0] or "Unknown binary/data"


def _read_limited(path: str, limit: int) -> bytes:
    with open(path, "rb") as f:
        return f.read(limit)


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    from math import log2

    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    return -sum((c / total) * log2(c / total) for c in counts if c)


def _human_size(size: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"
