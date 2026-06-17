"""
sandbox.py
──────────
Runs APK analysis in an isolated child process with layered timeouts.

Architecture:
  1. Pre-validation (zip-bomb detection, size checks) — runs in main process
  2. Subprocess with per-stage signal.alarm() timeouts:
     - Stage A: Androguard full parse (30s limit)
     - Stage B: apkInspector + raw fallback (45s limit)
  3. If Stage A times out, Stage B still runs — we never lose the entire analysis
"""

import multiprocessing
import os
import signal
import traceback
import zipfile
import json
import tempfile
from typing import Tuple, Optional, Dict, Any

# ── Timeout constants ──────────────────────────────────────────────────────────
OVERALL_TIMEOUT_SECONDS = 180   # Hard wall-clock limit for subprocess
ANDROGUARD_STAGE_TIMEOUT = 60   # Increased from 30s to 60s for larger APKs
FALLBACK_STAGE_TIMEOUT = 60     # Increased from 45s to 60s

# ── Zip-bomb / malformed APK pre-checks ────────────────────────────────────────
MAX_APK_SIZE_BYTES = 150 * 1024 * 1024   # 150 MB raw APK
MAX_DECOMPRESSED_RATIO = 50              # bomb if decompressed > 50x raw size
MAX_ZIP_ENTRIES = 10_000                 # sane file count limit


class StageTimeout(Exception):
    """Raised when a single analysis stage exceeds its time budget."""
    pass


def _pre_validate(apk_path: str) -> Optional[str]:
    """
    Quick sanity checks BEFORE spawning the analysis subprocess.
    Returns an error string if the APK should be rejected, else None.
    """
    size = os.path.getsize(apk_path)
    if size > MAX_APK_SIZE_BYTES:
        return f"APK too large ({size / 1024 / 1024:.1f} MB) — max {MAX_APK_SIZE_BYTES // (1024*1024)} MB"

    try:
        with zipfile.ZipFile(apk_path, "r") as z:
            entries = z.namelist()
            if len(entries) > MAX_ZIP_ENTRIES:
                return f"Zip-bomb suspect: {len(entries)} entries (max {MAX_ZIP_ENTRIES})"

            # Check decompression ratio without actually decompressing
            total_compressed = sum(info.compress_size for info in z.infolist())
            total_uncompressed = sum(info.file_size for info in z.infolist())
            if total_compressed > 0:
                ratio = total_uncompressed / total_compressed
                if ratio > MAX_DECOMPRESSED_RATIO and total_uncompressed > 500 * 1024 * 1024:
                    return f"Zip-bomb suspect: {ratio:.0f}x decompression ratio, {total_uncompressed / (1024*1024):.0f} MB uncompressed"

            # Must have an AndroidManifest.xml
            if "AndroidManifest.xml" not in entries:
                return "Not a valid APK: missing AndroidManifest.xml"

    except zipfile.BadZipFile:
        # Still allow it — the fallback extractor can handle partially broken zips
        pass
    except Exception as e:
        return f"Pre-validation error: {type(e).__name__}: {e}"

    return None


def _stage_alarm_handler(signum, frame):
    raise StageTimeout()


def _worker(apk_path: str, temp_result_path: str):
    """
    Runs inside the child process. Uses signal.alarm() for per-stage limits.
    Writes results to a temp file to avoid multiprocessing.Queue deadlocks on large strings.
    """
    try:
        # Restrict child from spawning further children (belt-and-suspenders)
        try:
            import resource
            resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))
        except Exception:
            pass

        from analyzer.apk_analyzer import analyze_apk_staged
        result = analyze_apk_staged(
            apk_path,
            androguard_timeout=ANDROGUARD_STAGE_TIMEOUT,
            fallback_timeout=FALLBACK_STAGE_TIMEOUT,
        )
        
        with open(temp_result_path, "w", encoding="utf-8") as f:
            json.dump(("ok", result), f)
    except Exception as e:
        try:
            with open(temp_result_path, "w", encoding="utf-8") as f:
                json.dump(("error", f"{type(e).__name__}: {str(e)}\n{traceback.format_exc()}"), f)
        except Exception:
            pass


def sandboxed_analyze(apk_path: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """
    Analyze an APK in an isolated subprocess.

    Returns:
        (result_dict, None)  on success
        (None, error_str)    on failure / timeout
    """
    # ── Stage 0: Pre-validation (fast, in main process) ──────────────────────
    pre_err = _pre_validate(apk_path)
    if pre_err:
        return None, pre_err

    # Create a temp file safely to collect JSON results from the sandbox child
    fd, temp_result_path = tempfile.mkstemp(suffix=".json")
    os.close(fd)

    try:
        # ── Stage 1-2: Subprocess analysis ───────────────────────────────────────
        ctx = multiprocessing.get_context("spawn")   # Fresh interpreter, no shared state

        proc = ctx.Process(
            target=_worker,
            args=(apk_path, temp_result_path),
            name="apk-sandbox",
            daemon=True,
        )
        proc.start()
        proc.join(timeout=OVERALL_TIMEOUT_SECONDS)

        if proc.is_alive():
            proc.terminate()
            proc.join(timeout=5)
            if proc.is_alive():
                proc.kill()
                proc.join()
            return None, f"Analysis timed out after {OVERALL_TIMEOUT_SECONDS}s — APK may be malformed or excessively complex"

        # Collect result from temp file
        if os.path.exists(temp_result_path) and os.path.getsize(temp_result_path) > 0:
            try:
                with open(temp_result_path, "r", encoding="utf-8") as f:
                    status, payload = json.load(f)
                if status == "ok":
                    return payload, None
                else:
                    return None, payload
            except Exception as e:
                return None, f"Failed to read sandbox results: {str(e)}"
        else:
            exit_code = proc.exitcode
            return None, f"Subprocess exited unexpectedly without writing results (exit code {exit_code})"
    finally:
        # Always clean up the temp file
        if os.path.exists(temp_result_path):
            try:
                os.remove(temp_result_path)
            except Exception:
                pass
