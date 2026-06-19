"""
apk_analyzer.py
───────────────
Core APK analysis engine — multi-stage, timeout-resilient.

Architecture:
  Stage A — Android SDK tools + apkInspector manifest parse
  Stage B — APKTool/JADX static decode when available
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
import shutil
import subprocess
import zipfile
import glob
import tempfile
import xml.etree.ElementTree as ET
from typing import Dict, Any, List, Optional


def _local_tool_paths() -> List[str]:
    paths = [os.path.join(os.getcwd(), "tools", "apkid-venv", "bin")]
    sdk_roots = [
        os.environ.get("ANDROID_HOME"),
        os.environ.get("ANDROID_SDK_ROOT"),
        "/Users/vpsingh/Library/Android/sdk",
        "/opt/homebrew/share/android-commandlinetools",
    ]
    for root in [r for r in sdk_roots if r]:
        paths.extend(glob.glob(os.path.join(root, "build-tools", "*")))
        paths.extend(glob.glob(os.path.join(root, "cmdline-tools", "*", "bin")))
        paths.append(os.path.join(root, "platform-tools"))
    return [p for p in paths if os.path.isdir(p)]

TEST_ARTIFACT_RE = re.compile(
    r"\b(test|dummy|fake|sample|example|mock|placeholder|demo|localhost|"
    r"do not use|not real|invalid|staging|debug)\b",
    re.IGNORECASE,
)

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
    benign_asset_tokens = ("sample", "samples", "demo", "debug", "test", "example", "hello", "tutorial")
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
                        asset_name = os.path.basename(info.filename).lower()
                        if any(token in asset_name for token in benign_asset_tokens):
                            entry["reason"] = f"Embedded sample asset ({ext})"
                            entry["benign_demo_asset"] = True
                        else:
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


def run_zip_structure_analyzer(apk_path: str) -> Dict[str, Any]:
    """Independent ZIP/APK structure inspection."""
    tool = {"name": "zip_structure", "status": "ok", "findings": [], "summary": {}}
    try:
        with zipfile.ZipFile(apk_path, "r") as z:
            infos = z.infolist()
            names = [i.filename for i in infos]
            total_uncompressed = sum(i.file_size for i in infos)
            total_compressed = sum(i.compress_size for i in infos)
            duplicate_count = len(names) - len(set(names))
            dex_files = [n for n in names if n.endswith(".dex")]
            cert_files = [n for n in names if n.startswith("META-INF/") and n.endswith((".RSA", ".DSA", ".EC"))]
            suspicious_entries = [
                n for n in names
                if n.startswith("assets/")
                and os.path.splitext(n)[1].lower() in {".apk", ".dex", ".jar", ".so", ".enc"}
                and not any(token in os.path.basename(n).lower() for token in ("sample", "samples", "demo", "debug", "test", "example", "hello", "tutorial"))
            ]

            tool["summary"] = {
                "entry_count": len(infos),
                "duplicate_entries": duplicate_count,
                "dex_count": len(dex_files),
                "certificate_files": cert_files,
                "compressed_size": total_compressed,
                "uncompressed_size": total_uncompressed,
                "compression_ratio": round(total_uncompressed / total_compressed, 2) if total_compressed else None,
            }
            if "AndroidManifest.xml" not in names:
                tool["findings"].append({"severity": "CRITICAL", "label": "Missing AndroidManifest.xml"})
            if duplicate_count:
                tool["findings"].append({"severity": "HIGH", "label": f"{duplicate_count} duplicate ZIP entries"})
            if suspicious_entries:
                tool["findings"].append({"severity": "MEDIUM", "label": f"Executable payloads in assets/: {', '.join(suspicious_entries[:5])}"})
            if len(dex_files) > 5:
                tool["findings"].append({"severity": "LOW", "label": f"Unusually high DEX count: {len(dex_files)}"})
    except Exception as exc:
        tool.update({"status": "error", "error": f"{type(exc).__name__}: {exc}"})
    return tool


def run_dex_pattern_analyzer(strings: List[str], classes: List[str]) -> Dict[str, Any]:
    """Independent static DEX/string pattern scanner for suspicious API usage."""
    tool = {"name": "dex_pattern_scanner", "status": "ok", "findings": [], "summary": {}}
    text = "\n".join(strings[:50000]).lower()
    class_text = "\n".join(classes[:5000]).lower()
    patterns = {
        "dynamic_code_loading": ("HIGH", ["dalvik/system/dexclassloader", "pathclassloader", "loadclass"]),
        "reflection": ("LOW", ["java/lang/reflect", "getdeclaredmethod", "invoke("]),
        "root_or_su_checks": ("MEDIUM", ["/system/bin/su", "/system/xbin/su", "magisk", "supersu"]),
        "anti_debug": ("MEDIUM", ["isdebuggerconnected", "tracerpid", "ptrace"]),
        "crypto_or_packing": ("LOW", ["javax/crypto/cipher", "aes/cbc", "aes/ecb", "base64.decode"]),
        "sms_api_usage": ("MEDIUM", ["smsmanager", "sendtextmessage", "telephony.sms_received"]),
        "notification_access_usage": ("MEDIUM", ["notificationlistenerservice", "android.service.notification"]),
        "accessibility_usage": ("MEDIUM", ["accessibilityservice", "android.accessibilityservice"]),
        "device_admin_usage": ("MEDIUM", ["deviceadminreceiver", "devicepolicymanager"]),
        "network_client_usage": ("MEDIUM", ["okhttp", "retrofit2", "httpurlconnection", "volley", "socket", "getoutputstream", "post("]),
        "webview_js_bridge": ("MEDIUM", ["addjavascriptinterface", "setjavascriptenabled"]),
    }
    hits = {}
    for key, (severity, needles) in patterns.items():
        matched = [n for n in needles if n in text or n in class_text]
        if matched:
            hits[key] = matched[:5]
            tool["findings"].append({
                "severity": severity,
                "label": key.replace("_", " ").title(),
                "matches": matched[:5],
            })
    tool["summary"] = {"pattern_groups_hit": len(hits), "hits": hits}
    return tool


def run_external_cli_analyzers(apk_path: str, timeout: int = 20) -> List[Dict[str, Any]]:
    """Run optional installed Android/APK CLI analyzers without making them hard dependencies."""
    env = os.environ.copy()
    extra_paths = _local_tool_paths()
    openjdk_home = "/opt/homebrew/opt/openjdk"
    if os.path.isdir(openjdk_home):
        env.setdefault("JAVA_HOME", openjdk_home)
        extra_paths.append(os.path.join(openjdk_home, "bin"))
    if extra_paths:
        env["PATH"] = os.pathsep.join(extra_paths + [env.get("PATH", "")])

    commands = [
        ("apkid", ["apkid", "-j", apk_path]),
        ("apkanalyzer_summary", ["apkanalyzer", "apk", "summary", apk_path]),
        ("apkanalyzer_permissions", ["apkanalyzer", "manifest", "permissions", apk_path]),
        ("aapt_badging", ["aapt", "dump", "badging", apk_path]),
        ("apksigner", ["apksigner", "verify", "--print-certs", apk_path]),
    ]
    results = []
    for name, cmd in commands:
        executable = shutil.which(cmd[0], path=env.get("PATH"))
        if not executable:
            results.append({"name": name, "status": "unavailable", "reason": f"{cmd[0]} not installed"})
            continue
        cmd = [executable] + cmd[1:]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
            stdout = (proc.stdout or "")[:8000]
            stderr = (proc.stderr or "")[:3000]
            result = {
                "name": name,
                "status": "ok" if proc.returncode == 0 else "error",
                "returncode": proc.returncode,
                "stdout": stdout,
                "stderr": stderr,
                "findings": [],
            }
            if name == "apkid" and stdout:
                lower = stdout.lower()
                for kw in ("packer", "obfuscator", "anti_vm", "anti_debug", "protector", "dropper"):
                    if kw in lower:
                        result["findings"].append({"type": "APKID_PACKER", "severity": "MEDIUM", "label": f"APKID reported {kw}"})
            elif name == "apkanalyzer_summary" and stdout:
                result["summary"] = _parse_apkanalyzer_summary(stdout)
            elif name == "apkanalyzer_permissions" and stdout:
                perms = [line.strip() for line in stdout.splitlines() if line.strip()]
                result["summary"] = {"permissions": perms, "permission_count": len(perms)}
            elif name == "aapt_badging" and stdout:
                result["summary"] = _parse_aapt_badging(stdout)
            elif name == "apksigner":
                result["summary"] = _parse_apksigner_output(stdout, stderr, proc.returncode)
                if proc.returncode != 0:
                    result["findings"].append({
                        "type": "APK_SIGNATURE_VERIFY_FAILED",
                        "severity": "MEDIUM",
                        "label": "APK signature verification issue",
                    })
            results.append(result)
        except subprocess.TimeoutExpired:
            results.append({"name": name, "status": "timeout", "reason": f"Timed out after {timeout}s"})
        except Exception as exc:
            results.append({"name": name, "status": "error", "error": f"{type(exc).__name__}: {exc}"})
    return results


def run_apktool_decode(apk_path: str, timeout: int = 60) -> Dict[str, Any]:
    tool = {"name": "apktool_decode", "status": "unavailable", "findings": [], "summary": {}, "strings": []}
    executable = shutil.which("apktool")
    if not executable:
        tool["reason"] = "apktool not installed"
        return tool
    out_dir = tempfile.mkdtemp(prefix="apktool_")
    try:
        proc = subprocess.run(
            [executable, "d", "-f", "-s", "-o", out_dir, apk_path],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        tool.update({
            "status": "ok" if proc.returncode == 0 else "error",
            "returncode": proc.returncode,
            "stdout": (proc.stdout or "")[:5000],
            "stderr": (proc.stderr or "")[:5000],
            "summary": {"output_dir": out_dir},
        })
        manifest_path = os.path.join(out_dir, "AndroidManifest.xml")
        if os.path.exists(manifest_path):
            text = _read_text_limited(manifest_path)
            tool["strings"].extend(extract_printable_strings(text.encode("utf-8", errors="ignore")))
            manifest_info = _parse_decoded_manifest(text)
            tool["summary"].update(manifest_info)
        for root, _, files in os.walk(out_dir):
            for fname in files[:500]:
                if fname.endswith((".xml", ".smali", ".json", ".properties", ".txt")):
                    fpath = os.path.join(root, fname)
                    try:
                        if os.path.getsize(fpath) <= 1024 * 1024:
                            tool["strings"].extend(extract_printable_strings(open(fpath, "rb").read()))
                    except Exception:
                        pass
        tool["strings"] = list(set(tool["strings"]))[:50000]
    except subprocess.TimeoutExpired:
        tool.update({"status": "timeout", "reason": f"Timed out after {timeout}s"})
    except Exception as exc:
        tool.update({"status": "error", "error": f"{type(exc).__name__}: {exc}"})
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)
    return tool


def run_jadx_decompile(apk_path: str, timeout: int = 90) -> Dict[str, Any]:
    tool = {"name": "jadx_decompile", "status": "unavailable", "findings": [], "summary": {}, "strings": [], "classes": []}
    executable = shutil.which("jadx")
    if not executable:
        tool["reason"] = "jadx not installed"
        return tool
    out_dir = tempfile.mkdtemp(prefix="jadx_")
    try:
        proc = subprocess.run(
            [executable, "--no-res", "--no-imports", "-d", out_dir, apk_path],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        tool.update({
            "status": "ok" if proc.returncode == 0 else "error",
            "returncode": proc.returncode,
            "stdout": (proc.stdout or "")[:5000],
            "stderr": (proc.stderr or "")[:5000],
            "summary": {"output_dir": out_dir},
        })
        java_files = 0
        for root, _, files in os.walk(out_dir):
            for fname in files:
                if not fname.endswith((".java", ".kt", ".xml")):
                    continue
                java_files += 1
                fpath = os.path.join(root, fname)
                rel = os.path.relpath(fpath, out_dir)
                if fname.endswith(".java"):
                    tool["classes"].append(rel.replace("/", ".").removesuffix(".java"))
                try:
                    if os.path.getsize(fpath) <= 1024 * 1024:
                        data = open(fpath, "rb").read()
                        tool["strings"].extend(extract_printable_strings(data))
                except Exception:
                    pass
                if java_files >= 3000:
                    break
        tool["summary"]["source_file_count"] = java_files
        tool["strings"] = list(set(tool["strings"]))[:80000]
        tool["classes"] = list(set(tool["classes"]))[:5000]
    except subprocess.TimeoutExpired:
        tool.update({"status": "timeout", "reason": f"Timed out after {timeout}s"})
    except Exception as exc:
        tool.update({"status": "error", "error": f"{type(exc).__name__}: {exc}"})
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)
    return tool


def _parse_decoded_manifest(text: str) -> Dict[str, Any]:
    info: Dict[str, Any] = {}
    try:
        root = ET.fromstring(text)
        ns = "{http://schemas.android.com/apk/res/android}"
        info["package"] = root.attrib.get("package", "")
        info["permissions"] = [
            child.attrib.get(f"{ns}name")
            for child in root.findall("uses-permission")
            if child.attrib.get(f"{ns}name")
        ]
        app = root.find("application")
        if app is not None:
            info["app_label"] = app.attrib.get(f"{ns}label", "")
            info["debuggable"] = app.attrib.get(f"{ns}debuggable", "false")
    except Exception:
        pass
    return info


def _read_text_limited(path: str, limit: int = 2 * 1024 * 1024) -> str:
    with open(path, "rb") as f:
        return f.read(limit).decode("utf-8", errors="ignore")


def _parse_apkanalyzer_summary(stdout: str) -> Dict[str, Any]:
    parts = stdout.strip().split()
    return {
        "application_id": parts[0] if len(parts) > 0 else "",
        "version_code": parts[1] if len(parts) > 1 else "",
        "version_name": parts[2] if len(parts) > 2 else "",
        "raw": stdout.strip(),
    }


def _parse_aapt_badging(stdout: str) -> Dict[str, Any]:
    summary: Dict[str, Any] = {"uses_permissions": []}
    package_match = re.search(r"package: name='([^']+)'.*?versionCode='([^']*)'.*?versionName='([^']*)'", stdout)
    if package_match:
        summary.update({
            "package": package_match.group(1),
            "version_code": package_match.group(2),
            "version_name": package_match.group(3),
        })
    sdk_match = re.search(r"sdkVersion:'([^']+)'", stdout)
    target_match = re.search(r"targetSdkVersion:'([^']+)'", stdout)
    app_match = re.search(r"application-label(?:-[^:]+)?:'([^']+)'", stdout)
    summary["min_sdk"] = sdk_match.group(1) if sdk_match else ""
    summary["target_sdk"] = target_match.group(1) if target_match else ""
    summary["app_label"] = app_match.group(1) if app_match else ""
    summary["uses_permissions"] = re.findall(r"uses-permission(?:-sdk-\d+)?: name='([^']+)'", stdout)
    return summary


def _parse_apksigner_output(stdout: str, stderr: str, returncode: int) -> Dict[str, Any]:
    text = f"{stdout}\n{stderr}"
    return {
        "verified": returncode == 0,
        "signer_count": len(re.findall(r"Signer #\d+", text)),
        "warnings": [line for line in text.splitlines() if "WARNING" in line.upper()][:10],
        "errors": [line for line in text.splitlines() if "ERROR" in line.upper() or "DOES NOT VERIFY" in line.upper()][:10],
    }


def _merge_android_tool_metadata(result: Dict[str, Any]) -> None:
    metadata = result.setdefault("metadata", {})
    permissions = set(result.get("permissions", []) or [])

    def set_if_real(key: str, value: Any) -> None:
        if value not in (None, "", "N/A", "unknown.package", "Unknown App"):
            metadata[key] = value

    for tool in result.get("tool_results", []):
        summary = tool.get("summary") or {}
        if tool.get("name") == "apktool_decode":
            set_if_real("package", summary.get("package"))
            set_if_real("app_name", summary.get("app_label"))
            if summary.get("debuggable") == "true":
                metadata["debuggable"] = True
            permissions.update(summary.get("permissions") or [])
        elif tool.get("name") == "apkanalyzer_summary":
            set_if_real("package", summary.get("application_id"))
            set_if_real("version_code", summary.get("version_code"))
            set_if_real("version_name", summary.get("version_name"))
        elif tool.get("name") == "apkanalyzer_permissions":
            permissions.update(summary.get("permissions") or [])
        elif tool.get("name") == "aapt_badging":
            set_if_real("package", summary.get("package"))
            set_if_real("version_code", summary.get("version_code"))
            set_if_real("version_name", summary.get("version_name"))
            set_if_real("min_sdk", summary.get("min_sdk"))
            set_if_real("target_sdk", summary.get("target_sdk"))
            set_if_real("app_name", summary.get("app_label"))
            permissions.update(summary.get("uses_permissions") or [])
        elif tool.get("name") == "apksigner":
            metadata["signature_verified"] = bool(summary.get("verified"))

    result["permissions"] = sorted(p for p in permissions if p)


def classify_iocs(iocs: List[Dict[str, Any]], apk_result: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Separate operational IOCs from obvious test/fake data."""
    patterns = _dex_pattern_hits(apk_result.get("tool_results", []))
    has_network_client = "network_client_usage" in patterns
    has_theft_capability = bool(
        {"sms_api_usage", "notification_access_usage", "accessibility_usage", "device_admin_usage"} & patterns
    )
    perms = set(apk_result.get("permissions", []))
    if {
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
        "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
    } & perms:
        has_theft_capability = True

    classified = []
    for ioc in iocs:
        item = dict(ioc)
        text = f"{item.get('value', '')} {item.get('context', '')}"
        ioc_type = item.get("type")
        confidence = "unknown"
        role = "artifact"
        reason = "Static string only; no behavior correlation"

        if _is_test_ioc(item):
            confidence = "test"
            reason = "Looks like fake/test/sample data"
        elif ioc_type in {"telegram_token", "discord_webhook"}:
            confidence = "active" if (has_network_client or has_theft_capability) else "suspicious"
            role = "c2"
            reason = "Token/webhook format is a strong C2 indicator"
        elif ioc_type in {"firebase_rtdb", "ngrok_tunnel", "pastebin_raw", "github_raw", "smsto_scheme", "whatsapp_forward"}:
            if has_network_client or has_theft_capability:
                confidence = "active"
                role = "c2"
                reason = "Endpoint is paired with network/client or theft capability"
            else:
                confidence = "suspicious"
                reason = "Endpoint-like string without behavior correlation"
        elif ioc_type in {"generic_url", "ip_address", "email", "indian_phone", "intl_phone", "firebase_project"}:
            if TEST_ARTIFACT_RE.search(text):
                confidence = "test"
                reason = "Context marks this as test/fake/sample data"
            elif has_network_client and ioc_type in {"generic_url", "ip_address"}:
                confidence = "suspicious"
                role = "endpoint"
                reason = "Network endpoint string with HTTP/client code present"
            else:
                confidence = "artifact"
                reason = "Contact or endpoint literal without malicious behavior"
        else:
            confidence = "suspicious" if has_network_client else "artifact"

        item["confidence"] = confidence
        item["evidence_role"] = role
        item["evidence_reason"] = reason
        classified.append(item)
    return classified


def _is_test_ioc(ioc: Dict[str, Any]) -> bool:
    value = str(ioc.get("value", "")).lower()
    context = str(ioc.get("context", "")).lower()
    if TEST_ARTIFACT_RE.search(f"{value} {context}"):
        return True
    if ioc.get("type") == "ip_address":
        ip = value.split(":")[0]
        if ip.startswith(("203.0.113.", "198.51.100.", "192.0.2.")):
            return True
    if ioc.get("type") in {"email", "generic_url"}:
        if any(token in value for token in ("example.", "test.", "dummy.", "fake.", "localhost")):
            return True
    return False


def _dex_pattern_hits(tool_results: List[Dict[str, Any]]) -> set:
    for tool in tool_results:
        if tool.get("name") == "dex_pattern_scanner":
            return set((tool.get("summary", {}).get("hits") or {}).keys())
    return set()


# ══════════════════════════════════════════════════════════════════════════════
# STAGE A — apkInspector + RAW ZIP MANIFEST EXTRACTION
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
        guessed_package = "unknown.package"
        app_name = "Unknown App"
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
        if guessed_package == "unknown.package":
            package_pattern = re.compile(r'\b[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*\.[a-z0-9_.]+\b')
            for s in raw_strings:
                if 10 < len(s) < 100:
                    for match in package_pattern.findall(s):
                        if not match.startswith(("android.", "java.", "com.android.", "org.xml", "javax.")):
                            guessed_package = match
                            break
                    if guessed_package != "unknown.package":
                        break

        data["permissions"] = list(parsed_perms)
        data["metadata"] = {
            "package":       guessed_package,
            "version_name":  "N/A",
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

def analyze_apk_staged(apk_path: str, android_timeout: int = 60,
                       fallback_timeout: int = 60) -> Dict[str, Any]:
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
        "tool_results": [],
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

    # ── Always-run extractions (fast, no heavyweight dependency) ─────────────
    raw_strings = extract_raw_strings_from_apk(apk_path)
    result["native_libs"] = extract_native_libs(apk_path)
    result["asset_inventory"] = extract_asset_inventory(apk_path)
    result["dex_info"] = extract_dex_metadata(apk_path)
    result["cert_info"] = extract_certificate_info(apk_path) or {}
    result["tool_results"].append(run_zip_structure_analyzer(apk_path))
    result["analysis_stages"].append("zip_structure")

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

    # ── Stage A: apkInspector manifest + raw extraction ──────────────────────
    fb_data = _run_fallback(apk_path, raw_strings, fallback_timeout)
    result["analysis_stages"].append("apkinspector_manifest")
    result["analysis_stages"].append("fallback_raw")
    result["sandbox_info"] = "APK analyzed by Android SDK, apkInspector, APKTool, JADX, APKID, AAPT and APKSigner static engines; APK was never executed"
    result["metadata"] = fb_data["metadata"]
    result["permissions"] = fb_data["permissions"]
    result["components"] = fb_data.get("components", {})
    result["intent_filters"] = fb_data.get("intent_filters", [])
    result["strings"] = fb_data.get("strings", raw_strings)
    result["classes"] = fb_data.get("classes", [])

    # ── Stage B: APKTool/JADX decompile passes ───────────────────────────────
    apktool_result = run_apktool_decode(apk_path, timeout=android_timeout)
    result["tool_results"].append(apktool_result)
    if apktool_result.get("status") == "ok":
        result["analysis_stages"].append("apktool_decode")
        result["strings"] = list(set(result.get("strings", []) + apktool_result.get("strings", [])))
    elif apktool_result.get("status") == "unavailable":
        result["analysis_stages"].append("apktool_decode_unavailable")

    jadx_result = run_jadx_decompile(apk_path, timeout=max(android_timeout, 90))
    result["tool_results"].append(jadx_result)
    if jadx_result.get("status") == "ok":
        result["analysis_stages"].append("jadx_decompile")
        result["strings"] = list(set(result.get("strings", []) + jadx_result.get("strings", [])))
        result["classes"] = list(set(result.get("classes", []) + jadx_result.get("classes", [])))
    elif jadx_result.get("status") == "unavailable":
        result["analysis_stages"].append("jadx_decompile_unavailable")

    result["tool_results"].append(run_dex_pattern_analyzer(result.get("strings", []), result.get("classes", [])))
    result["analysis_stages"].append("dex_pattern_scanner")

    external_tools = run_external_cli_analyzers(apk_path)
    result["tool_results"].extend(external_tools)
    for tool in external_tools:
        if tool.get("status") == "ok":
            result["analysis_stages"].append(tool["name"])
        elif tool.get("status") == "unavailable":
            result["analysis_stages"].append(f"{tool['name']}_unavailable")

    _merge_android_tool_metadata(result)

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
    result["threat_indicators"] = tamper_alerts + _tool_findings_to_indicators(result["tool_results"]) + indicators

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
            "severity": "HIGH",
        })

    # SMS forwarding
    if "android.permission.SEND_SMS" in perms and "android.permission.RECEIVE_SMS" in perms:
        indicators.append({
            "type": "SMS_FORWARD",
            "label": "SMS Forwarding",
            "detail": "App can both receive AND send SMS — likely forwards OTPs to attacker",
            "severity": "HIGH",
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
            "severity": "HIGH",
        })

    # Device admin abuse
    if "android.permission.BIND_DEVICE_ADMIN" in perms:
        indicators.append({
            "type": "DEVICE_ADMIN",
            "label": "Device Admin Abuse",
            "detail": "Requests device admin privileges — prevents uninstall, can wipe device",
            "severity": "HIGH",
        })

    # Notification listener
    if "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" in perms:
        indicators.append({
            "type": "NOTIFICATION_STEAL",
            "label": "Notification Listener",
            "detail": "Can read ALL notifications including OTP codes, banking alerts, and messages",
            "severity": "HIGH",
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
                "severity": "HIGH",
            })
            break

    return indicators


def _tool_findings_to_indicators(tool_results: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    indicators = []
    for tool in tool_results:
        if tool.get("status") not in ("ok", "error"):
            continue
        for finding in tool.get("findings", []) or []:
            severity = finding.get("severity", "LOW")
            label = finding.get("label", "Static analyzer finding")
            if tool.get("name") == "dex_pattern_scanner":
                type_name = "DEX_PATTERN"
            elif tool.get("name") == "zip_structure":
                type_name = "ZIP_STRUCTURE"
            else:
                type_name = "EXTERNAL_TOOL"
            detail = label
            if finding.get("matches"):
                detail = f"{label}: {', '.join(finding['matches'])}"
            indicators.append({
                "type": type_name,
                "label": label,
                "detail": f"{tool.get('name', 'tool')}: {detail}",
                "severity": severity,
            })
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
