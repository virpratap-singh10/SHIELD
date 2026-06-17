"""
app.py  (Phase 2 — Sandbox + Case Management)
──────────────────────────────────────────────
Flask backend for APK Forensics Intel Dashboard.

APK Analysis Endpoints:
  POST /api/analyze                    — Sandboxed APK analysis
  POST /api/telegram/query             — Live Telegram C2 intelligence

Case Management Endpoints:
  POST   /api/cases                    — Create new case
  GET    /api/cases                    — List all cases
  GET    /api/cases/search?q=          — Search cases
  GET    /api/cases/<id>               — Get case detail
  PUT    /api/cases/<id>/notes         — Update collaborative notes
  PUT    /api/cases/<id>/status        — Update case status
  GET    /api/cases/<id>/version       — Poll for note version (real-time sync)
  POST   /api/cases/<id>/attach        — Attach an analysis result to a case
  GET    /api/analyses/<id>            — Get full analysis JSON

  GET    /                             — Dashboard
"""

import os
import uuid
import tempfile
import logging
from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
from werkzeug.utils import secure_filename

from analyzer.sandbox import sandboxed_analyze
from analyzer.pattern_extractor import extract_iocs
from analyzer.telegram_intel import query_bot
import database as db

# ── App setup ────────────────────────────────────────────────────────────────

app = Flask(__name__, template_folder="templates", static_folder="static")
CORS(app)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
log = logging.getLogger(__name__)

app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024   # 100 MB
UPLOAD_FOLDER = tempfile.gettempdir()
ALLOWED_EXT   = {"apk"}


def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXT


# ── Dashboard ────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


# ══════════════════════════════════════════════════════════════════════════════
# APK ANALYSIS  (sandboxed)
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/api/analyze", methods=["POST"])
def analyze():
    if "apk" not in request.files:
        return jsonify({"error": "No file uploaded. Use field name 'apk'."}), 400

    file = request.files["apk"]
    if file.filename == "":
        return jsonify({"error": "No file selected."}), 400
    if not allowed_file(file.filename):
        return jsonify({"error": "Only .apk files are accepted."}), 400

    # Optional: which case to auto-attach to
    attach_to_case   = request.form.get("case_id", "").strip()
    officer_name     = request.form.get("officer_name", "Unknown Officer").strip()
    badge_number     = request.form.get("badge_number", "N/A").strip()

    original_name = secure_filename(file.filename)
    tmp_path      = os.path.join(UPLOAD_FOLDER, f"{uuid.uuid4().hex}_{original_name}")

    try:
        file.save(tmp_path)
        log.info(f"APK saved to {tmp_path} ({os.path.getsize(tmp_path)} bytes)")
        log.info("Launching sandboxed analysis subprocess...")

        # ── SANDBOXED analysis ────────────────────────────────────────────────
        apk_data, error = sandboxed_analyze(tmp_path)

        if error or apk_data is None:
            return jsonify({
                "status":    "error",
                "error":     error or "Unknown sandbox error",
                "file_info": {"filename": original_name},
                "sandbox":   True,
            }), 500

        if apk_data.get("status") == "error":
            return jsonify({
                "status":  "error",
                "error":   apk_data.get("error", "Analysis failed"),
                "sandbox": True,
            }), 500

        # ── IOC extraction ────────────────────────────────────────────────────
        all_strings = apk_data.get("strings", [])
        iocs        = extract_iocs(all_strings)

        # ── Threat score ──────────────────────────────────────────────────────
        threat_score = _compute_threat_score(apk_data, iocs)

        # ── Network Flows ─────────────────────────────────────────────────────
        network_flows = _compute_network_flows(iocs)

        tg_tokens = [i["value"] for i in iocs if i["type"] == "telegram_token"]

        response = {
            "status":                 "ok",
            "sandbox":                True,
            "sandbox_info":           apk_data.get("sandbox_info", "APK analyzed in isolated subprocess — never executed"),
            "analysis_stages":        apk_data.get("analysis_stages", []),
            "file_info":              apk_data["file_info"],
            "metadata":               apk_data["metadata"],
            "permissions":            apk_data["permissions"],
            "dangerous_permissions":  apk_data["dangerous_permissions"],
            "components":             apk_data["components"],
            "intent_filters":         apk_data.get("intent_filters", []),
            "iocs":                   iocs,
            "network_flows":          network_flows,
            "threat_indicators":      apk_data["threat_indicators"],
            "threat_score":           threat_score,
            "telegram_tokens_found":  tg_tokens,
            "string_count":           len(all_strings),
            "class_count":            len(apk_data.get("classes", [])),
            "native_libs":            apk_data.get("native_libs", []),
            "asset_inventory":        apk_data.get("asset_inventory", {}),
            "dex_info":               apk_data.get("dex_info", {}),
            "cert_info":              apk_data.get("cert_info", {}),
        }

        # ── Auto-attach to case if requested ──────────────────────────────────
        if attach_to_case:
            try:
                db.attach_analysis(
                    case_id       = attach_to_case,
                    apk_filename  = original_name,
                    threat_score  = threat_score,
                    analysis_data = response,
                    officer_name  = officer_name,
                    badge_number  = badge_number,
                )
                response["attached_to_case"] = attach_to_case
                log.info(f"Analysis attached to case {attach_to_case}")
            except Exception as e:
                log.warning(f"Could not attach to case: {e}")

        log.info(f"Analysis complete — IOCs: {len(iocs)}, Score: {threat_score}/100")
        return jsonify(response)

    except Exception as e:
        log.exception("Unhandled error")
        return jsonify({"error": str(e), "sandbox": True}), 500
    finally:
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
                log.info(f"Temp file cleaned up: {tmp_path}")
        except Exception:
            pass


# ══════════════════════════════════════════════════════════════════════════════
# TELEGRAM C2
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/api/telegram/query", methods=["POST"])
def telegram_query():
    data  = request.get_json(force=True, silent=True) or {}
    token = data.get("token", "").strip()
    if not token:
        return jsonify({"error": "No token provided."}), 400
    log.info(f"Querying Telegram API for token: {token[:12]}...")
    intel = query_bot(token)
    return jsonify(intel)


# ══════════════════════════════════════════════════════════════════════════════
# CASE MANAGEMENT
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/api/cases", methods=["GET"])
def list_cases():
    limit  = int(request.args.get("limit", 100))
    offset = int(request.args.get("offset", 0))
    cases  = db.get_all_cases(limit=limit, offset=offset)
    return jsonify({"cases": cases, "count": len(cases)})


@app.route("/api/cases/search", methods=["GET"])
def search_cases():
    q = request.args.get("q", "").strip()
    if not q:
        return jsonify({"cases": [], "count": 0})
    results = db.search_cases(q)
    return jsonify({"cases": results, "count": len(results)})


@app.route("/api/cases", methods=["POST"])
def create_case():
    data = request.get_json(force=True, silent=True) or {}
    title        = data.get("title", "").strip()
    description  = data.get("description", "").strip()
    officer_name = data.get("officer_name", "").strip()
    badge_number = data.get("badge_number", "").strip()
    tags         = data.get("tags", "").strip()

    if not title:
        return jsonify({"error": "Case title is required."}), 400
    if not officer_name:
        return jsonify({"error": "Officer name is required."}), 400
    if not badge_number:
        return jsonify({"error": "Badge number is required."}), 400

    case = db.create_case(
        title=title, description=description,
        officer_name=officer_name, badge_number=badge_number,
        tags=tags,
    )
    log.info(f"Case created: {case['case_number']} by {officer_name}")
    return jsonify(case), 201


@app.route("/api/cases/<case_id>", methods=["GET"])
def get_case(case_id):
    case = db.get_case(case_id)
    if not case:
        return jsonify({"error": "Case not found."}), 404
    return jsonify(case)


@app.route("/api/cases/<case_id>", methods=["DELETE"])
def delete_case(case_id):
    data = request.get_json(force=True, silent=True) or {}
    officer_name = (data.get("officer_name") or request.args.get("officer_name") or "Unknown Officer").strip()
    badge_number = (data.get("badge_number") or request.args.get("badge_number") or "N/A").strip()

    case = db.get_case(case_id)
    if not case:
        return jsonify({"error": "Case not found."}), 404

    success = db.delete_case(case_id)
    if success:
        log.warning(f"Case deleted: {case['case_number']} (ID: {case_id}) by {officer_name} ({badge_number})")
        return jsonify({"status": "ok", "message": f"Case {case['case_number']} deleted."})
    else:
        return jsonify({"error": "Failed to delete case."}), 500


@app.route("/api/cases/<case_id>/notes", methods=["PUT"])
def update_notes(case_id):
    data         = request.get_json(force=True, silent=True) or {}
    notes        = data.get("notes", "")
    officer_name = data.get("officer_name", "Unknown Officer").strip()
    badge_number = data.get("badge_number", "N/A").strip()

    case = db.get_case(case_id)
    if not case:
        return jsonify({"error": "Case not found."}), 404

    updated = db.update_case_notes(
        case_id=case_id, notes=notes,
        officer_name=officer_name, badge_number=badge_number,
    )
    return jsonify({
        "notes_version": updated["notes_version"],
        "updated_at":    updated["updated_at"],
        "updated_by":    officer_name,
    })


@app.route("/api/cases/<case_id>/status", methods=["PUT"])
def update_status(case_id):
    data         = request.get_json(force=True, silent=True) or {}
    status       = data.get("status", "ACTIVE").strip().upper()
    officer_name = data.get("officer_name", "Unknown Officer").strip()
    badge_number = data.get("badge_number", "N/A").strip()

    valid_statuses = {"ACTIVE", "CLOSED", "PENDING", "REFERRED"}
    if status not in valid_statuses:
        return jsonify({"error": f"Status must be one of {valid_statuses}"}), 400

    case = db.get_case(case_id)
    if not case:
        return jsonify({"error": "Case not found."}), 404

    updated = db.update_case_status(case_id, status, officer_name, badge_number)
    return jsonify({"status": updated["status"], "updated_at": updated["updated_at"]})


@app.route("/api/cases/<case_id>/version", methods=["GET"])
def get_version(case_id):
    """Lightweight polling endpoint — returns only version + metadata."""
    ver = db.get_case_version(case_id)
    if not ver:
        return jsonify({"error": "Case not found."}), 404
    return jsonify(ver)


@app.route("/api/cases/<case_id>/attach", methods=["POST"])
def attach_to_case(case_id):
    data         = request.get_json(force=True, silent=True) or {}
    analysis     = data.get("analysis", {})
    officer_name = data.get("officer_name", "Unknown Officer").strip()
    badge_number = data.get("badge_number", "N/A").strip()

    if not analysis:
        return jsonify({"error": "No analysis data provided."}), 400

    case = db.get_case(case_id)
    if not case:
        return jsonify({"error": "Case not found."}), 404

    analysis_id = db.attach_analysis(
        case_id       = case_id,
        apk_filename  = analysis.get("file_info", {}).get("filename", "unknown.apk"),
        threat_score  = analysis.get("threat_score", 0),
        analysis_data = analysis,
        officer_name  = officer_name,
        badge_number  = badge_number,
    )
    return jsonify({"analysis_id": analysis_id, "case_id": case_id}), 201


@app.route("/api/analyses/<analysis_id>", methods=["GET"])
def get_analysis(analysis_id):
    data = db.get_analysis_json(analysis_id)
    if not data:
        return jsonify({"error": "Analysis not found."}), 404
    return jsonify(data)


# ── Threat score ──────────────────────────────────────────────────────────────

def _compute_threat_score(apk_data: dict, iocs: list) -> int:
    indicators = apk_data.get("threat_indicators", [])
    
    critical_items = [x for x in indicators if x.get("severity") == "CRITICAL"] + [x for x in iocs if x.get("severity") == "CRITICAL"]
    high_items = [x for x in indicators if x.get("severity") == "HIGH"] + [x for x in iocs if x.get("severity") == "HIGH"]
    medium_items = [x for x in indicators if x.get("severity") == "MEDIUM"] + [x for x in iocs if x.get("severity") == "MEDIUM"]
    low_items = [x for x in indicators if x.get("severity") == "LOW"] + [x for x in iocs if x.get("severity") == "LOW"]
    
    if critical_items:
        score = 75 + len(critical_items) * 3 + len(high_items) * 1.5
        return min(int(score), 100)
    elif high_items:
        score = 50 + len(high_items) * 3 + len(medium_items) * 1
        return min(int(score), 74)
    elif medium_items:
        score = 25 + len(medium_items) * 2 + len(low_items) * 0.5
        return min(int(score), 49)
    elif low_items:
        score = 5 + len(low_items) * 1
        return min(int(score), 24)
    else:
        return 0


# ── Network flows ─────────────────────────────────────────────────────────────

def _compute_network_flows(iocs: list) -> list:
    flows = []
    for i in iocs:
        if i["type"] == "telegram_token":
            flows.append({
                "source": "Victim's Device (SMS / OTP)",
                "destination_type": "Telegram Bot C2 Channel",
                "destination": f"api.telegram.org/bot{i['value'][:12]}... (Token: {i['value']})",
                "description": "Intercepted SMS, OTPs, and device information are forwarded to this Telegram Bot C2 channel via HTTP requests.",
                "severity": "CRITICAL",
                "link": f"https://api.telegram.org/bot{i['value']}/getMe"
            })
        elif i["type"] == "firebase_rtdb":
            flows.append({
                "source": "Victim's Device (SMS / OTP / Credentials)",
                "destination_type": "Firebase Realtime Database",
                "destination": i["value"],
                "description": "Exfiltrated SMS messages and OTP logs are uploaded to this Firebase Realtime Database in real time.",
                "severity": "CRITICAL",
                "link": i["value"]
            })
        elif i["type"] == "firebase_storage":
            flows.append({
                "source": "Victim's Device (Photos / Files)",
                "destination_type": "Firebase Cloud Storage",
                "destination": i["value"],
                "description": "Stolen files, screen recordings, or media files are uploaded to this Firebase storage bucket.",
                "severity": "HIGH",
                "link": i["value"]
            })
        elif i["type"] == "generic_url":
            flows.append({
                "source": "Victim's Device (Data Logs)",
                "destination_type": "Custom C2 / Remote Web Server",
                "destination": i["value"],
                "description": "The app makes outgoing connections to this HTTP/HTTPS server, likely a custom backend controller or logging panel.",
                "severity": "HIGH",
                "link": i["value"]
            })
        elif i["type"] == "ip_address":
            flows.append({
                "source": "Victim's Device (Raw TCP/UDP socket or HTTP)",
                "destination_type": "Hardcoded Server IP Address",
                "destination": i["value"],
                "description": "Stolen data is sent directly to this hardcoded IP address, bypassing DNS resolution to evade security filters.",
                "severity": "CRITICAL",
                "link": f"http://{i['value']}"
            })
        elif i["type"] == "whatsapp_forward":
            flows.append({
                "source": "Victim's Device (SMS / Message)",
                "destination_type": "WhatsApp Redirect Target",
                "destination": f"wa.me/{i['value']}",
                "description": "Incoming messages or registration prompts redirect the user or forward logs directly to this WhatsApp contact phone number.",
                "severity": "HIGH",
                "link": f"https://wa.me/{i['value']}"
            })
        elif i["type"] == "smsto_scheme":
            flows.append({
                "source": "Victim's Device (SMS Message)",
                "destination_type": "SMS Forward Target Number",
                "destination": i["value"],
                "description": "The malware programmatically constructs and sends SMS text messages containing intercepted OTPs to this number.",
                "severity": "CRITICAL",
                "link": None
            })
        elif i["type"] == "discord_webhook":
            flows.append({
                "source": "Victim's Device (Stolen Logs / OTPs)",
                "destination_type": "Discord C2 Webhook Channel",
                "destination": i["value"],
                "description": "OTPs, SMS messages, and device credentials are post-forwarded directly into a Discord channel via this webhook.",
                "severity": "CRITICAL",
                "link": i["value"]
            })
        elif i["type"] == "ngrok_tunnel":
            flows.append({
                "source": "Victim's Device (Outgoing C2 traffic)",
                "destination_type": "Ngrok Proxied Tunnel Server",
                "destination": i["value"],
                "description": "App connects to this Ngrok tunnel domain, forwarding traffic to the attacker's localhost C2 server hidden behind Ngrok proxy.",
                "severity": "HIGH",
                "link": f"https://{i['value']}"
            })
        elif i["type"] == "upi_address":
            flows.append({
                "source": "Victim / Banking App Transaction",
                "destination_type": "Scammer UPI Virtual Payment Address",
                "destination": i["value"],
                "description": "Financial frauds/automated banking redirects route funds or initiate payment authorization to this UPI ID.",
                "severity": "HIGH",
                "link": None
            })
        elif i["type"] == "github_raw":
            flows.append({
                "source": "Victim's Device (Configuration pull)",
                "destination_type": "GitHub Raw Payload Host",
                "destination": i["value"],
                "description": "Malware pulls dynamic settings, C2 URLs, or dropper payload URLs directly from this raw GitHub repository file.",
                "severity": "HIGH",
                "link": i["value"]
            })
        elif i["type"] == "pastebin_raw":
            flows.append({
                "source": "Victim's Device (Configuration pull)",
                "destination_type": "Pastebin Raw Payload Host",
                "destination": i["value"],
                "description": "App retrieves dynamic configuration instructions or updated C2 IP addresses hosted anonymously on Pastebin.",
                "severity": "HIGH",
                "link": i["value"]
            })
        elif i["type"] == "crypto_wallet":
            flows.append({
                "source": "Victim's Assets / Ransom page",
                "destination_type": "Crypto Wallet Target",
                "destination": i["value"],
                "description": "Ransom or stolen funds are exfiltrated to this cryptocurrency address.",
                "severity": "HIGH",
                "link": None
            })
            
    # Deduplicate flows
    unique_flows = []
    seen = set()
    for f in flows:
        key = f"{f['destination_type']}::{f['destination']}"
        if key not in seen:
            seen.add(key)
            unique_flows.append(f)
            
    return unique_flows


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("""
╔══════════════════════════════════════════════════════════╗
║      APK FORENSICS INTEL DASHBOARD — CYBER CELL          ║
║      Backend running at http://localhost:5000            ║
║      Phase 2: Sandbox + Case Management enabled          ║
╚══════════════════════════════════════════════════════════╝
""")
    app.run(debug=True, host="0.0.0.0", port=5000)
