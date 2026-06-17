"""
apk_analyzer.py
───────────────
Core APK analysis engine — multi-stage, timeout-resilient.

Architecture:
  Stage A — Androguard full parse (with signal.alarm timeout)
  Stage B — apkInspector + raw ZIP string extraction (fallback if A fails)
  Stage C — Always runs: threat indicators, component analysis

Extracts:
  - APK metadata (package, version, certificate)
  - AndroidManifest permissions, components
  - All DEX strings (across all classes/methods)
  - Class names, method names (for obfuscation detection)
  - Anti-tampering / integrity checks
  - Native library inventory
  - Asset file listing
"""

import os
import re
import io
import signal
import hashlib
import zipfile
import traceback
import xml.etree.ElementTree as ET
from typing import Dict, Any, List, Optional

# ── apkInspector imports ──────────────────────────────────────────────────────
try:
    from apkInspector.indicators import apk_tampering_check
    from apkInspector.axml import parse_apk_for_manifest
    HAS_APKINSPECTOR = True
except ImportError:
    HAS_APKINSPECTOR = False

# ── Dangerous permissions database ───────────────────────────────────────────
DANGEROUS_PERMISSIONS = {
    "android.permission.READ_SMS":              ("CRITICAL", "Read all SMS messages"),
    "android.permission.RECEIVE_SMS":           ("CRITICAL", "Intercept incoming SMS/OTP"),
    "android.permission.SEND_SMS":              ("CRITICAL", "Send SMS (forward OTPs)"),
    "android.permission.RECEIVE_MMS":           ("HIGH",     "Intercept MMS messages"),
    "android.permission.READ_CONTACTS":         ("HIGH",     "Read contact list"),
    "android.permission.READ_CALL_LOG":         ("HIGH",     "Read call history"),
    "android.permission.RECORD_AUDIO":          ("HIGH",     "Record microphone"),
    "android.permission.CAMERA":                ("HIGH",     "Access camera"),
    "android.permission.ACCESS_FINE_LOCATION":  ("MEDIUM",   "Precise GPS location"),
    "android.permission.READ_PHONE_STATE":      ("MEDIUM",   "Read device ID / IMEI"),
    "android.permission.PROCESS_OUTGOING_CALLS":("HIGH",     "Intercept outgoing calls"),
    "android.permission.BIND_ACCESSIBILITY_SERVICE": ("CRITICAL", "Accessibility abuse (screen scraping)"),
    "android.permission.SYSTEM_ALERT_WINDOW":   ("HIGH",     "Draw overlay on other apps"),
    "android.permission.RECEIVE_BOOT_COMPLETED":("MEDIUM",   "Auto-start on device boot"),
    "android.permission.INTERNET":              ("LOW",      "Internet access (required for C2)"),
    "android.permission.WRITE_EXTERNAL_STORAGE":("LOW",      "Write to storage"),
    "android.permission.GET_ACCOUNTS":          ("MEDIUM",   "Enumerate device accounts"),
    "android.permission.USE_BIOMETRIC":         ("MEDIUM",   "Biometric access"),
    "android.permission.REQUEST_INSTALL_PACKAGES":("HIGH",   "Install additional APKs"),
    "android.permission.READ_PHONE_NUMBERS":    ("MEDIUM",   "Read phone number from SIM"),
    "android.permission.ACCESS_WIFI_STATE":     ("LOW",      "Read WiFi network info"),
    "android.permission.CHANGE_WIFI_STATE":     ("MEDIUM",   "Modify WiFi connections"),
    "android.permission.WAKE_LOCK":             ("LOW",      "Prevent device sleep"),
    "android.permission.FOREGROUND_SERVICE":    ("LOW",      "Run foreground service"),
    "android.permission.QUERY_ALL_PACKAGES":    ("MEDIUM",   "List all installed apps"),
    "android.permission.BIND_DEVICE_ADMIN":     ("CRITICAL", "Device admin (cannot uninstall)"),
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE": ("CRITICAL", "Read all notifications"),
    "android.permission.READ_EXTERNAL_STORAGE": ("MEDIUM",   "Read files/photos"),
    "android.permission.ACCESS_COARSE_LOCATION":("MEDIUM",   "Approximate location"),
    "android.permission.MODIFY_AUDIO_SETTINGS": ("LOW",      "Modify audio settings"),
    "android.permission.RECEIVE_WAP_PUSH":      ("HIGH",     "Receive WAP push messages"),
    "android.permission.READ_CALENDAR":         ("MEDIUM",   "Read calendar events"),
    "android.permission.WRITE_CONTACTS":        ("HIGH",     "Modify contacts"),
}


class StageTimeout(Exception):
    """Raised when a single analysis stage exceeds its time budget."""
    pass


def _alarm_handler(signum, frame):
    raise StageTimeout("Analysis stage timed out")


# ══════════════════════════════════════════════════════════════════════════════
# UTILITY FUNCTIONS
# ══════════════════════════════════════════════════════════════════════════════

def compute_hashes(path: str) -> Dict[str, str]:
    with open(path, "rb") as f:
        data = f.read()
    return {
        "md5":    hashlib.md5(data).hexdigest(),
        "sha1":   hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def extract_printable_strings(data: bytes, min_len: int = 4) -> List[str]:
    """Extract ASCII and UTF-16LE printable strings from binary data."""
    ascii_re = re.compile(rb'[\x20-\x7E]{' + str(min_len).encode() + rb',}')
    strings = [s.decode('ascii', errors='ignore') for s in ascii_re.findall(data)]

    utf16_re = re.compile(rb'(?:[\x20-\x7E]\x00){' + str(min_len).encode() + rb',}')
    for s in utf16_re.findall(data):
        try:
            strings.append(s.decode('utf-16le', errors='ignore'))
        except Exception:
            pass

    return list(set(strings))


def extract_raw_strings_from_apk(apk_path: str) -> List[str]:
    """Extract printable strings directly from ZIP entries (DEX, assets, configs)."""
    strings = []
    # Skip extensions that are media, fonts, images, or archives
    ignored_extensions = {
        '.png', '.jpg', '.jpeg', '.gif', '.webp', '.bmp', '.ico', '.svg',
        '.mp3', '.wav', '.ogg', '.m4a', '.aac', '.mid', '.mp4', '.mkv', '.webm', '.avi', '.3gp',
        '.ttf', '.otf', '.woff', '.woff2',
        '.pdf', '.epub', '.zip', '.tar', '.gz', '.tgz', '.rar', '.7z'
    }
    try:
        with zipfile.ZipFile(apk_path, "r") as z:
            for name in z.namelist():
                ext = os.path.splitext(name)[1].lower()
                if ext in ignored_extensions:
                    continue

                is_target = (
                    name.endswith(".dex") or
                    (name.startswith("assets/") and ext not in ignored_extensions) or
                    name == "resources.arsc" or
                    name == "AndroidManifest.xml" or
                    ext in {".properties", ".json", ".xml", ".txt", ".cfg", ".ini", ".bin", ".dat", ".sh", ".py", ".js", ".so"}
                )
                if is_target:
                    try:
                        data = z.read(name)
                        # Skip very large files (>5 MB per entry) to prevent CPU hogging
                        if len(data) > 5 * 1024 * 1024:
                            continue
                        strings.extend(extract_printable_strings(data))
                    except Exception:
                        pass
    except Exception:
        pass
    return list(set(strings))


def extract_native_libs(apk_path: str) -> List[Dict[str, Any]]:
    """Inventory native .so libraries bundled in the APK."""
    libs = []
    try:
        with zipfile.ZipFile(apk_path, "r") as z:
            for info in z.infolist():
                if info.filename.endswith(".so") and "lib/" in info.filename:
                    parts = info.filename.split("/")
                    arch = parts[1] if len(parts) > 1 else "unknown"
                    libs.append({
                        "filename": info.filename,
                        "arch": arch,
                        "size_bytes": info.file_size,
                        "size_human": _human_size(info.file_size),
                    })
    except Exception:
        pass
    return libs


def extract_asset_inventory(apk_path: str) -> Dict[str, Any]:
    """Catalog assets/ directory and flag suspicious file types."""
    suspicious_extensions = {".dex", ".apk", ".jar", ".so", ".bin", ".dat", ".enc", ".zip", ".rar", ".7z"}
    inventory = {"files": [], "suspicious_files": [], "total_count": 0, "total_size": 0}
    try:
        with zipfile.ZipFile(apk_path, "r") as z:
            for info in z.infolist():
                if info.filename.startswith("assets/"):
                    entry = {
                        "filename": info.filename,
                        "size_bytes": info.file_size,
                        "size_human": _human_size(info.file_size),
                    }
                    inventory["files"].append(entry)
                    inventory["total_count"] += 1
                    inventory["total_size"] += info.file_size

                    ext = os.path.splitext(info.filename)[1].lower()
                    if ext in suspicious_extensions:
                        entry["reason"] = f"Hidden payload ({ext})"
                        inventory["suspicious_files"].append(entry)
    except Exception:
        pass
    inventory["total_size_human"] = _human_size(inventory["total_size"])
    # Limit to first 50 entries for display
    if len(inventory["files"]) > 50:
        inventory["files"] = inventory["files"][:50]
        inventory["truncated"] = True
    return inventory


def extract_certificate_info(apk_path: str) -> Optional[Dict[str, Any]]:
    """Extract signing certificate info from the APK using raw ZIP parsing."""
    cert_info = None
    try:
        with zipfile.ZipFile(apk_path, "r") as z:
            cert_files = [n for n in z.namelist() if n.startswith("META-INF/") and
                         (n.endswith(".RSA") or n.endswith(".DSA") or n.endswith(".EC"))]
            if cert_files:
                cert_info = {"cert_files": cert_files}
                # Read MANIFEST.MF for signing metadata
                try:
                    manifest_data = z.read("META-INF/MANIFEST.MF").decode("utf-8", errors="ignore")
                    entries_signed = manifest_data.count("SHA-256-Digest:")
                    entries_signed += manifest_data.count("SHA1-Digest:")
                    cert_info["entries_signed"] = entries_signed
                    cert_info["manifest_preview"] = manifest_data[:500]
                except Exception:
                    pass
    except Exception:
        pass
    return cert_info


def extract_dex_metadata(apk_path: str) -> Dict[str, Any]:
    """Extract DEX file count, sizes, and header information."""
    dex_info = {"dex_files": [], "total_count": 0, "multidex": False}
    try:
        with zipfile.ZipFile(apk_path, "r") as z:
            for info in z.infolist():
                if info.filename.endswith(".dex"):
                    dex_entry = {
                        "filename": info.filename,
                        "size_bytes": info.file_size,
                        "size_human": _human_size(info.file_size),
                    }
                    # Read DEX header for magic + version
                    try:
                        data = z.read(info.filename)[:16]
                        if data[:4] == b'dex\n':
                            dex_entry["version"] = data[4:8].decode("ascii", errors="ignore").strip('\x00')
                    except Exception:
                        pass
                    dex_info["dex_files"].append(dex_entry)
                    dex_info["total_count"] += 1
            dex_info["multidex"] = dex_info["total_count"] > 1
    except Exception:
        pass
    return dex_info


# ══════════════════════════════════════════════════════════════════════════════
# STAGE A — ANDROGUARD FULL PARSE
# ══════════════════════════════════════════════════════════════════════════════

def _run_androguard(apk_path: str, timeout: int) -> Optional[Dict[str, Any]]:
    """
    Attempt full Androguard parse with a signal.alarm() timeout.
    Returns parsed data dict or None on failure/timeout.
    """
    old_handler = signal.signal(signal.SIGALRM, _alarm_handler)
    signal.alarm(timeout)
    try:
        from androguard.core.apk import APK
        a = APK(apk_path)

        data: Dict[str, Any] = {}

        # Metadata
        cert_info = None
        try:
            certs = a.get_certificates_v1()
            if certs:
                cert = list(certs)[0]
                cert_info = {
                    "serial":  str(cert.serial_number),
                    "issuer":  cert.issuer.human_friendly if hasattr(cert, 'issuer') else "N/A",
                }
        except Exception:
            pass

        data["metadata"] = {
            "package":       a.get_package(),
            "version_name":  a.get_androidversion_name(),
            "version_code":  a.get_androidversion_code(),
            "min_sdk":       a.get_min_sdk_version(),
            "target_sdk":    a.get_target_sdk_version(),
            "app_name":      _safe_str(a.get_app_name()),
            "certificate":   cert_info,
            "declared_perms": list(a.get_declared_permissions()),
        }

        # Permissions
        data["permissions"] = list(a.get_permissions() or [])

        # Components
        data["components"] = {
            "activities": list(a.get_activities() or []),
            "services":   list(a.get_services() or []),
            "receivers":  list(a.get_receivers() or []),
            "providers":  list(a.get_providers() or []),
        }

        # Intent filters (reveals deep-link schemes, broadcast intercepts)
        intent_filters = []
        try:
            manifest_xml = a.get_android_manifest_xml()
            if manifest_xml is not None:
                for comp_tag in ["activity", "service", "receiver"]:
                    for comp in manifest_xml.iter(comp_tag):
                        comp_name = comp.get("{http://schemas.android.com/apk/res/android}name", "")
                        for intent in comp.iter("intent-filter"):
                            actions = [act.get("{http://schemas.android.com/apk/res/android}name", "")
                                      for act in intent.iter("action")]
                            categories = [cat.get("{http://schemas.android.com/apk/res/android}name", "")
                                         for cat in intent.iter("category")]
                            data_schemes = []
                            for d in intent.iter("data"):
                                scheme = d.get("{http://schemas.android.com/apk/res/android}scheme", "")
                                host = d.get("{http://schemas.android.com/apk/res/android}host", "")
                                if scheme or host:
                                    data_schemes.append({"scheme": scheme, "host": host})
                            if actions:
                                intent_filters.append({
                                    "component": comp_name,
                                    "component_type": comp_tag,
                                    "actions": actions,
                                    "categories": categories,
                                    "data_schemes": data_schemes,
                                })
        except Exception:
            pass
        data["intent_filters"] = intent_filters[:100]

        # DEX strings + classes
        androguard_strings = []
        classes = []
        try:
            from androguard.core.dex import DEX
            for dex_bytes in a.get_all_dex():
                try:
                    df = DEX(dex_bytes, using_api=a.get_target_sdk_version())
                    for s in df.get_strings():
                        val = s.get_value()
                        if val and len(val) > 3:
                            androguard_strings.append(val)
                    for cls in df.get_classes():
                        name = cls.get_name()
                        if name:
                            classes.append(name.replace("/", ".").strip("L;"))
                except Exception:
                    pass
        except Exception:
            pass

        data["strings"] = androguard_strings
        data["classes"] = classes[:500]

        signal.alarm(0)
        return data

    except StageTimeout:
        return None
    except Exception:
        return None
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old_handler)


# ══════════════════════════════════════════════════════════════════════════════
# STAGE B — FALLBACK: apkInspector + RAW ZIP
# ══════════════════════════════════════════════════════════════════════════════

def _run_fallback(apk_path: str, raw_strings: List[str], timeout: int) -> Dict[str, Any]:
    """
    Fallback parsing using apkInspector AXML + raw string mining.
    Always succeeds (returns partial data at worst).
    """
    old_handler = signal.signal(signal.SIGALRM, _alarm_handler)
    signal.alarm(timeout)
    try:
        data: Dict[str, Any] = {}

        # Parse manifest with apkInspector
        manifest_xml = None
        if HAS_APKINSPECTOR:
            try:
                manifest_xml = parse_apk_for_manifest(apk_path, raw=False, lite=False)
            except Exception:
                pass

        parsed_perms = set()
        guessed_package = "unknown.obfuscated.malware"
        app_name = "Unknown App (Decompilation Fallback)"
        components = {"activities": [], "services": [], "receivers": [], "providers": []}
        intent_filters = []

        if manifest_xml:
            try:
                root = ET.fromstring(manifest_xml)
                guessed_package = root.attrib.get("package", guessed_package)

                # Permissions
                ns = "{http://schemas.android.com/apk/res/android}"
                for child in root.findall("uses-permission"):
                    name = child.attrib.get(f"{ns}name")
                    if name:
                        parsed_perms.add(name)

                app_el = root.find("application")
                if app_el is not None:
                    app_name = app_el.attrib.get(f"{ns}label", app_name)

                    # Components
                    for act in app_el.findall("activity"):
                        n = act.attrib.get(f"{ns}name", "")
                        if n:
                            components["activities"].append(n)
                    for svc in app_el.findall("service"):
                        n = svc.attrib.get(f"{ns}name", "")
                        if n:
                            components["services"].append(n)
                    for rcv in app_el.findall("receiver"):
                        n = rcv.attrib.get(f"{ns}name", "")
                        if n:
                            components["receivers"].append(n)
                    for prov in app_el.findall("provider"):
                        n = prov.attrib.get(f"{ns}name", "")
                        if n:
                            components["providers"].append(n)

                    # Intent filters from XML
                    for comp_tag in ["activity", "service", "receiver"]:
                        for comp in app_el.findall(comp_tag):
                            comp_name = comp.attrib.get(f"{ns}name", "")
                            for intent in comp.findall("intent-filter"):
                                actions = [a.attrib.get(f"{ns}name", "") for a in intent.findall("action")]
                                categories = [c.attrib.get(f"{ns}name", "") for c in intent.findall("category")]
                                data_schemes = []
                                for d in intent.findall("data"):
                                    scheme = d.attrib.get(f"{ns}scheme", "")
                                    host = d.attrib.get(f"{ns}host", "")
                                    if scheme or host:
                                        data_schemes.append({"scheme": scheme, "host": host})
                                if actions:
                                    intent_filters.append({
                                        "component": comp_name,
                                        "component_type": comp_tag,
                                        "actions": actions,
                                        "categories": categories,
                                        "data_schemes": data_schemes,
                                    })

                # Min/target SDK
                for child in root.findall("uses-sdk"):
                    min_sdk = child.attrib.get(f"{ns}minSdkVersion")
                    target_sdk = child.attrib.get(f"{ns}targetSdkVersion")
            except Exception:
                min_sdk = None
                target_sdk = None
        else:
            min_sdk = None
            target_sdk = None

        # Grep permissions from raw strings as further fallback
        if not parsed_perms:
            perm_pattern = re.compile(r'android\.permission\.[A-Z_]+')
            for s in raw_strings:
                for match in perm_pattern.findall(s):
                    parsed_perms.add(match)

        # Guess package from strings if not found
        if guessed_package == "unknown.obfuscated.malware":
            package_pattern = re.compile(r'\b[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*\.[a-z0-9_.]+\b')
            for s in raw_strings:
                if 10 < len(s) < 100:
                    for match in package_pattern.findall(s):
                        if not match.startswith(("android.", "java.", "com.android.", "org.xml", "javax.")):
                            guessed_package = match
                            break
                    if guessed_package != "unknown.obfuscated.malware":
                        break

        data["permissions"] = list(parsed_perms)
        data["metadata"] = {
            "package":       guessed_package,
            "version_name":  "N/A (Decompilation Fallback)",
            "version_code":  "N/A",
            "min_sdk":       min_sdk or "N/A",
            "target_sdk":    target_sdk or "N/A",
            "app_name":      app_name,
            "certificate":   None,
            "declared_perms": [],
        }
        data["components"] = components
        data["intent_filters"] = intent_filters[:100]
        data["strings"] = raw_strings
        data["classes"] = []

        signal.alarm(0)
        return data

    except StageTimeout:
        # Even on timeout, return what we have
        signal.alarm(0)
        return {
            "permissions": list(parsed_perms) if 'parsed_perms' in dir() else [],
            "metadata": {
                "package": guessed_package if 'guessed_package' in dir() else "unknown",
                "version_name": "N/A (Timed Out)", "version_code": "N/A",
                "min_sdk": "N/A", "target_sdk": "N/A",
                "app_name": "Unknown (Fallback Timed Out)",
                "certificate": None, "declared_perms": [],
            },
            "components": {},
            "intent_filters": [],
            "strings": raw_strings,
            "classes": [],
        }
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old_handler)


# ══════════════════════════════════════════════════════════════════════════════
# MAIN ENTRY POINT — STAGED ANALYSIS
# ══════════════════════════════════════════════════════════════════════════════

def analyze_apk_staged(apk_path: str, androguard_timeout: int = 30,
                       fallback_timeout: int = 45) -> Dict[str, Any]:
    """
    Full static analysis of an APK file using staged timeouts.
    This is the entry point called from the sandbox subprocess.
    """
    result: Dict[str, Any] = {
        "status": "ok",
        "file_info": {},
        "metadata": {},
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
        "threat_indicators": [],
        "analysis_stages": [],
        "error": None,
    }

    # ── File info ─────────────────────────────────────────────────────────────
    size_bytes = os.path.getsize(apk_path)
    result["file_info"] = {
        "filename": os.path.basename(apk_path),
        "size_bytes": size_bytes,
        "size_human": _human_size(size_bytes),
        "hashes": compute_hashes(apk_path),
    }

    # ── Always-run extractions (fast, no Androguard dependency) ──────────────
    raw_strings = extract_raw_strings_from_apk(apk_path)
    result["native_libs"] = extract_native_libs(apk_path)
    result["asset_inventory"] = extract_asset_inventory(apk_path)
    result["dex_info"] = extract_dex_metadata(apk_path)
    result["cert_info"] = extract_certificate_info(apk_path) or {}

    # ── Tampering / Anti-Analysis Detection ──────────────────────────────────
    tamper_alerts = []
    if HAS_APKINSPECTOR:
        try:
            with open(apk_path, "rb") as f:
                apk_bytes = io.BytesIO(f.read())
            tamper_data = apk_tampering_check(apk_bytes, strict=False)

            zip_t = tamper_data.get("zip tampering", {})
            if zip_t:
                if "empty_keys" in zip_t or "unique_entries" in zip_t:
                    tamper_alerts.append({
                        "type": "ZIP_TAMPERING",
                        "label": "ZIP Structure Tampering",
                        "detail": "Obfuscation/Tampering detected in ZIP directory structure to evade signature scan",
                        "severity": "CRITICAL"
                    })
                for k, v in zip_t.items():
                    if isinstance(v, dict) and "differing headers" in v:
                        tamper_alerts.append({
                            "type": "HEADER_DISCREPANCY",
                            "label": f"Discrepancy: {k}",
                            "detail": f"Differing local vs central directory headers in {k} (Evasion Indicator)",
                            "severity": "CRITICAL"
                        })

            man_t = tamper_data.get("manifest tampering", {})
            if man_t:
                tamper_alerts.append({
                    "type": "MANIFEST_TAMPERING",
                    "label": "AndroidManifest Tampering",
                    "detail": f"Tampered AndroidManifest structure detected: {man_t}",
                    "severity": "CRITICAL"
                })
        except Exception:
            pass

    # ── Stage A: Androguard ──────────────────────────────────────────────────
    ag_data = _run_androguard(apk_path, androguard_timeout)

    if ag_data is not None:
        result["analysis_stages"].append("androguard_full")
        result["sandbox_info"] = "APK analyzed via Androguard static engine in isolated subprocess"

        result["metadata"] = ag_data["metadata"]
        result["permissions"] = ag_data["permissions"]
        result["components"] = ag_data["components"]
        result["intent_filters"] = ag_data.get("intent_filters", [])
        result["strings"] = list(set(ag_data.get("strings", []) + raw_strings))
        result["classes"] = ag_data.get("classes", [])
    else:
        # ── Stage B: Fallback ────────────────────────────────────────────────
        result["analysis_stages"].append("androguard_failed")
        result["analysis_stages"].append("fallback_raw")
        result["sandbox_info"] = "APK analyzed in fallback raw extractor — Androguard parser failed/timed out"

        fb_data = _run_fallback(apk_path, raw_strings, fallback_timeout)
        result["metadata"] = fb_data["metadata"]
        result["permissions"] = fb_data["permissions"]
        result["components"] = fb_data.get("components", {})
        result["intent_filters"] = fb_data.get("intent_filters", [])
        result["strings"] = fb_data.get("strings", raw_strings)
        result["classes"] = fb_data.get("classes", [])

    # ── Dangerous permissions scoring ────────────────────────────────────────
    for perm in result["permissions"]:
        if perm in DANGEROUS_PERMISSIONS:
            sev, desc = DANGEROUS_PERMISSIONS[perm]
            result["dangerous_permissions"].append({
                "permission": perm,
                "short":      perm.split(".")[-1],
                "severity":   sev,
                "description": desc,
            })
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    result["dangerous_permissions"].sort(key=lambda x: order.get(x["severity"], 4))

    # ── Suspicious asset detection ───────────────────────────────────────────
    suspicious_assets = result.get("asset_inventory", {}).get("suspicious_files", [])
    for sa in suspicious_assets:
        tamper_alerts.append({
            "type": "HIDDEN_PAYLOAD",
            "label": f"Suspicious Asset: {os.path.basename(sa['filename'])}",
            "detail": f"{sa['filename']} — {sa.get('reason', 'Hidden binary payload in assets')} ({sa.get('size_human', 'N/A')})",
            "severity": "HIGH",
        })

    # ── Native lib indicators ────────────────────────────────────────────────
    if result["native_libs"]:
        lib_names = [os.path.basename(l["filename"]) for l in result["native_libs"]]
        suspicious_libs = [n for n in lib_names if any(
            kw in n.lower() for kw in ["hook", "inject", "xposed", "substrate", "frida", "hide", "root"]
        )]
        if suspicious_libs:
            tamper_alerts.append({
                "type": "SUSPICIOUS_NATIVE_LIB",
                "label": "Suspicious Native Library",
                "detail": f"Native libraries with evasion/hooking keywords: {', '.join(suspicious_libs)}",
                "severity": "CRITICAL",
            })

    # ── Threat indicators (heuristics) ───────────────────────────────────────
    indicators = _compute_threat_indicators(result)
    result["threat_indicators"] = tamper_alerts + indicators

    return result


# Keep the old entry point as a wrapper for backwards compatibility
def analyze_apk(apk_path: str) -> Dict[str, Any]:
    """Legacy entry point — calls staged analysis with default timeouts."""
    return analyze_apk_staged(apk_path)


# ══════════════════════════════════════════════════════════════════════════════
# THREAT INDICATOR HEURISTICS
# ══════════════════════════════════════════════════════════════════════════════

def _compute_threat_indicators(result: Dict[str, Any]) -> List[Dict[str, str]]:
    indicators = []

    perms = set(result.get("permissions", []))

    # SMS interception combo
    sms_perms = {"android.permission.READ_SMS", "android.permission.RECEIVE_SMS"}
    if sms_perms.issubset(perms):
        indicators.append({
            "type": "SMS_INTERCEPTION",
            "label": "SMS Interception Combo",
            "detail": "App requests both READ_SMS + RECEIVE_SMS — classic OTP stealer pattern",
            "severity": "CRITICAL",
        })

    # SMS forwarding
    if "android.permission.SEND_SMS" in perms and "android.permission.RECEIVE_SMS" in perms:
        indicators.append({
            "type": "SMS_FORWARD",
            "label": "SMS Forwarding",
            "detail": "App can both receive AND send SMS — likely forwards OTPs to attacker",
            "severity": "CRITICAL",
        })

    # Boot persistence
    if "android.permission.RECEIVE_BOOT_COMPLETED" in perms:
        indicators.append({
            "type": "BOOT_PERSISTENCE",
            "label": "Boot Persistence",
            "detail": "App starts automatically on device reboot",
            "severity": "LOW",
        })

    # Overlay attack
    if "android.permission.SYSTEM_ALERT_WINDOW" in perms:
        indicators.append({
            "type": "OVERLAY_ATTACK",
            "label": "Screen Overlay Attack Capability",
            "detail": "Can draw UI overlays over other apps",
            "severity": "MEDIUM",
        })

    # Accessibility abuse
    if "android.permission.BIND_ACCESSIBILITY_SERVICE" in perms:
        indicators.append({
            "type": "ACCESSIBILITY_ABUSE",
            "label": "Accessibility Service Abuse",
            "detail": "Accessibility service abuse — can read screen content, simulate taps",
            "severity": "CRITICAL",
        })

    # Device admin abuse
    if "android.permission.BIND_DEVICE_ADMIN" in perms:
        indicators.append({
            "type": "DEVICE_ADMIN",
            "label": "Device Admin Abuse",
            "detail": "Requests device admin privileges — prevents uninstall, can wipe device",
            "severity": "CRITICAL",
        })

    # Notification listener
    if "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" in perms:
        indicators.append({
            "type": "NOTIFICATION_STEAL",
            "label": "Notification Listener",
            "detail": "Can read ALL notifications including OTP codes, banking alerts, and messages",
            "severity": "CRITICAL",
        })

    # Obfuscation check
    classes = result.get("classes", [])
    if classes:
        short = sum(1 for c in classes if len(c.split(".")[-1]) <= 2)
        ratio = short / len(classes)
        if ratio > 0.4 and len(classes) > 20:
            indicators.append({
                "type": "OBFUSCATED_CODE",
                "label": "Code Obfuscation Detected",
                "detail": f"{int(ratio*100)}% of class names are obfuscated (≤2 chars) — ProGuard/DexGuard used to minimize code size",
                "severity": "LOW",
            })

    # Dropper
    if "android.permission.REQUEST_INSTALL_PACKAGES" in perms:
        indicators.append({
            "type": "DROPPER",
            "label": "Dropper Behaviour",
            "detail": "Can install additional packages",
            "severity": "MEDIUM",
        })

    # Multi-DEX (can indicate evasion)
    dex_info = result.get("dex_info", {})
    if dex_info.get("multidex") and dex_info.get("total_count", 0) > 3:
        indicators.append({
            "type": "HEAVY_MULTIDEX",
            "label": "Excessive Multi-DEX",
            "detail": f"{dex_info['total_count']} DEX files — multiple classes files bundled",
            "severity": "LOW",
        })

    # Deep-link scheme abuse (check intent filters for custom schemes)
    intent_filters = result.get("intent_filters", [])
    custom_schemes = []
    for intf in intent_filters:
        for ds in intf.get("data_schemes", []):
            scheme = ds.get("scheme", "")
            if scheme and scheme not in ("http", "https", "content", "file", "geo", "tel", "mailto"):
                custom_schemes.append(scheme)
    if custom_schemes:
        indicators.append({
            "type": "CUSTOM_URL_SCHEME",
            "label": "Custom URL Scheme Handler",
            "detail": f"App registers custom deep-link schemes: {', '.join(list(set(custom_schemes))[:5])}",
            "severity": "LOW",
        })

    # SMS broadcast receiver check
    for intf in intent_filters:
        actions = intf.get("actions", [])
        if "android.provider.Telephony.SMS_RECEIVED" in actions:
            indicators.append({
                "type": "SMS_BROADCAST_RECEIVER",
                "label": "SMS Broadcast Receiver",
                "detail": f"Component '{intf['component']}' listens for incoming SMS broadcasts — intercepting text messages at system level",
                "severity": "CRITICAL",
            })
            break

    return indicators


# ══════════════════════════════════════════════════════════════════════════════
# HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def _human_size(size: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def _safe_str(val) -> str:
    if val is None:
        return "Unknown"
    return str(val)
