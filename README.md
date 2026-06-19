# Shield

Shield is a cyber-forensics and investigator workflow platform for suspicious file triage, malware lead extraction, case management, and briefing generation.

It is designed for police, cyber cell, and digital forensics teams that need more than a raw antivirus verdict. Shield combines cloud intelligence, local static analysis, runtime-oriented enrichment, and a local AI reasoning layer to help investigators move from a suspicious file to actionable leads.

## What Shield does

- Accepts suspicious files for analysis, including APKs and other common evidence formats.
- Correlates local static findings with VirusTotal and Hybrid Analysis intelligence.
- Extracts investigation leads such as domains, IPs, URLs, phone numbers, emails, UPI IDs, wallets, bot tokens, webhooks, and suspicious infrastructure.
- Maps likely communication or exfiltration destinations where evidence is available.
- Uses a local AI adjudication layer to reduce false positives and calibrate final threat scoring.
- Provides case management, collaborative notes, activity tracking, and attached analysis records.
- Generates investigator-facing briefings from analysis and case context.

## Core features

### 1. Multi-source file analysis

Shield supports a layered analysis pipeline:

- `VirusTotal` for hash lookup, reputation, static detections, and behavior relationships when available
- `Hybrid Analysis` for runtime-oriented enrichment and contacted infrastructure
- `Local static analysis` for unpacking, metadata extraction, lead extraction, and investigator-focused heuristics
- `Local AI adjudication` for final score normalization and false-positive reduction

### 2. APK analysis

For Android samples, Shield can extract:

- package metadata
- hashes
- Android permissions
- dangerous permissions
- exported components
- intent filters and deep links
- native libraries
- asset inventory
- certificate information
- DEX metadata
- strings and hardcoded artifacts

When local Android tooling is installed, Shield can also use:

- `aapt`
- `apktool`
- `jadx`

### 3. General file analysis

Shield is no longer limited to APKs. It can also triage:

- PE / EXE files
- Office-style documents
- ZIP-like containers and archive-based payloads
- other suspicious files where static indicators and leads can be extracted

### 4. Investigation lead extraction

Shield surfaces actionable leads, not just a malware label:

- domains
- IP addresses
- URLs
- emails
- Indian phone numbers
- UPI IDs
- crypto wallets
- Telegram bot tokens
- Discord webhooks
- Firebase backends
- suspicious dropped files and hidden payload clues

### 5. Threat scoring with false-positive reduction

Shield does not rely on a single provider score. It combines:

- VirusTotal detections and behavior relationships
- Hybrid Analysis verdicts and runtime evidence
- local static findings
- IOC confidence
- corroborated communication paths
- a local AI reasoning pass

This is especially important for noisy benign samples, demo apps, test artifacts, or files with suspicious-looking permissions but no meaningful malicious behavior.

### 6. Case management and briefing

The app includes:

- officer identity capture
- case creation and tagging
- case search and filtering
- attached analyses
- collaborative notes
- activity logging
- AI-generated investigator briefing support

### 7. OSINT workflow

Shield includes an investigator workflow for pivoting from extracted details into external intelligence work, including a Google AI Mode handoff path from the UI.

## Architecture overview

High-level flow:

1. Upload suspicious file
2. Run local static triage and enrichment
3. Query VirusTotal if configured
4. Query Hybrid Analysis if configured
5. Correlate leads and runtime signals
6. Pass the combined result through local AI adjudication
7. Present threat score, evidence, leads, network flows, and case actions

Main components:

- `app.py` - Flask application and HTTP API
- `templates/` - dashboard HTML
- `static/` - frontend JS and CSS
- `analyzer/apk_analyzer.py` - APK-focused static analysis
- `analyzer/file_analyzer.py` - general file triage
- `analyzer/free_local_analyzer.py` - no-key local enrichment layer
- `analyzer/vt_analyzer.py` - VirusTotal integration
- `analyzer/hybrid_analyzer.py` - Hybrid Analysis integration
- `analyzer/ai_adjudicator.py` - local AI scoring and briefing layer
- `database.py` - SQLite-backed case management

## Requirements

### Python

- Python 3.11+ recommended
- `pip`
- virtual environment support

### Python packages

Install from `requirements.txt`:

- Flask
- Flask-CORS
- requests
- beautifulsoup4
- python-dotenv
- werkzeug

### External tools

Some capabilities improve when the following are installed:

- `ollama` for local AI adjudication and briefing generation
- `apktool` for APK decode
- `jadx` for Android decompilation
- Android build tools providing `aapt`
- Java runtime / OpenJDK for Android tooling

Optional analysis helpers may also benefit from:

- `pefile`
- `oletools`
- `apkInspector`

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/virpratap-singh10/SHIELD.git
cd SHIELD
```

### 2. Create and activate a virtual environment

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Python dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure environment variables

Copy the example file:

```bash
cp .env.example .env
```

Then set the keys you want to use:

```env
VIRUSTOTAL_API_KEY=
HYBRID_ANALYSIS_API_KEY=
HYBRID_ANALYSIS_ENV_WINDOWS=160
HYBRID_ANALYSIS_ENV_ANDROID=200
SERPAPI_API_KEY=
LOCAL_AI_ENABLED=1
LOCAL_AI_BASE_URL=http://127.0.0.1:11434
LOCAL_AI_MODEL=llama3.2:3b
LOCAL_AI_AUTOSTART=1
```

Notes:

- `VIRUSTOTAL_API_KEY` enables VirusTotal intelligence
- `HYBRID_ANALYSIS_API_KEY` enables Hybrid Analysis enrichment
- `LOCAL_AI_*` configures the local reasoning layer
- the app can still run without all providers, but full capability needs proper configuration

### 5. Install local AI runtime

Install Ollama, then pull a suitable model:

```bash
ollama pull llama3.2:3b
```

Start Ollama:

```bash
ollama serve
```

### 6. Install Android analysis tooling

On macOS with Homebrew, a typical setup is:

```bash
brew install openjdk
brew install apktool
brew install jadx
```

For `aapt`, install Android SDK build tools and ensure they are in `PATH`, or configure:

- `ANDROID_HOME`
- `ANDROID_SDK_ROOT`

### 7. Run the app

Default Flask entrypoint:

```bash
python app.py
```

That starts the app on port `5000`.

For a fixed local development port without the reloader:

```bash
venv/bin/python -B -c "from app import app; app.run(host='127.0.0.1', port=5050, debug=False, use_reloader=False)"
```

Then open:

- `http://127.0.0.1:5000/`
or
- `http://127.0.0.1:5050/`

## How to use Shield

### Analyze workflow

1. Open the app
2. Enter officer identity
3. Upload a suspicious file
4. Review:
   - threat score
   - metadata
   - hashes
   - provider consensus
   - investigation snapshot
   - threat indicators
   - permissions
   - IOCs
   - network flows
   - investigation leads
   - lead corroboration
5. Attach the result to a case if needed

### Briefing workflow

Use the Briefing tab to turn technical scan results into an investigator-facing summary that can be used operationally.

### OSINT workflow

Use the OSINT page to prepare extracted intelligence for external pivoting, including the Google AI Mode handoff.

### Case workflow

Use Cases to:

- create a case
- maintain shared notes
- attach analysis evidence
- review prior activity
- track status over time

## API overview

Main routes in the current Flask app:

- `GET /` - main dashboard
- `POST /api/analyze` - run file analysis
- `POST /api/telegram/query` - query Telegram intelligence for detected tokens
- `POST /api/briefing/generate` - generate investigator briefing text
- case management routes under `/api/cases`
- attached analysis retrieval under `/api/analyses/<id>`

## Data storage

Shield uses SQLite locally:

- `cases.db` stores case records, activity, attached analyses, and OSINT reports

Important:

- this database may contain sensitive investigative data
- do not publish real operational data
- use sanitized or development-only data when sharing the repository

## Operational notes

- Uploaded files are processed through local static analysis and provider integrations.
- Local analysis is designed around evidence extraction and triage, not blind antivirus classification.
- The local AI layer is intended to reduce false positives and produce a more investigator-meaningful final score.
- Provider availability can affect depth of analysis.
- Some Android-focused enrichment depends on locally installed tools.

## Recommended setup for best results

For the strongest experience, use all of:

- VirusTotal API key
- Hybrid Analysis API key
- running Ollama instance with `llama3.2:3b`
- `apktool`
- `jadx`
- Android `aapt`

## Troubleshooting

### The app opens but analysis is limited

Check:

- `.env` exists
- API keys are configured correctly
- optional external tools are installed
- Ollama is running if local AI is enabled

### The reasoning layer says it is not ready

Check:

- `ollama serve` is running
- the configured model exists:

```bash
ollama list
```

- the configured model matches `LOCAL_AI_MODEL`

### Android analysis misses deep metadata

Install or fix:

- `apktool`
- `jadx`
- `aapt`
- Java / Android SDK tooling

### Port issues

If the app is already running on the chosen port, stop the old process or launch on a different local port.

## Security and usage note

Shield is an investigation aid. It should support analyst judgment, not replace it. A suspicious permission, embedded string, or isolated heuristic is not always proof of malware on its own. Final interpretation should consider corroborated evidence, runtime behavior, source context, and investigative goals.

## License

Add the project license you want to use here before public distribution.
