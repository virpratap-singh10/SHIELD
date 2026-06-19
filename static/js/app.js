/* ═══════════════════════════════════════════════════════════════════
   app.js — Shield
   ═══════════════════════════════════════════════════════════════════ */

'use strict';

// ── Global state ──────────────────────────────────────────────────
let currentResults   = null;
let selectedToken    = null;
let allIOCs          = [];
let currentFilter    = 'all';
let currentOfficer   = { name: '', badge: '' };
let allCases         = [];
let caseFilter       = 'ALL';
let caseSearchQuery  = '';
let currentCaseId    = null;
let currentCaseData  = null;
let briefingCaseCache = {};
let briefingAnalysisCache = {};
let notesPollInterval = null;
let lastNotesVersion = 0;
let isEditorFocused  = false;
let searchTimeout     = null;
let searchRequestSeq  = 0;

// ── DOM refs ───────────────────────────────────────────────────────
const uploadZone     = document.getElementById('upload-zone');
const fileInput      = document.getElementById('file-input');
const fileInfoBar    = document.getElementById('file-info-bar');
const fileNameDisp   = document.getElementById('file-name-display');
const fileSizeDisp   = document.getElementById('file-size-display');
const btnAnalyze     = document.getElementById('btn-analyze');
const consoleSection = document.getElementById('console-section');
const consoleInner   = document.getElementById('console-inner');
const consoleBadge   = document.getElementById('console-badge');
const resultsArea    = document.getElementById('results-area');
const headerClock    = document.getElementById('header-clock');

// Matrix rain removed for clean workspace aesthetics


// ══════════════════════════════════════════════════════════════════
// CLOCK
// ══════════════════════════════════════════════════════════════════
function updateClock() {
  const now = new Date();
  headerClock.textContent = now.toLocaleTimeString('en-IN', { hour12: false });
}
setInterval(updateClock, 1000);
updateClock();


// ══════════════════════════════════════════════════════════════════
// DRAG & DROP / FILE SELECTION
// ══════════════════════════════════════════════════════════════════
uploadZone.addEventListener('dragover', e => {
  e.preventDefault();
  uploadZone.classList.add('drag-over');
});
uploadZone.addEventListener('dragleave', () => uploadZone.classList.remove('drag-over'));
uploadZone.addEventListener('drop', e => {
  e.preventDefault();
  uploadZone.classList.remove('drag-over');
  const file = e.dataTransfer.files[0];
  if (file) handleFileSelected(file);
});

uploadZone.addEventListener('click', (e) => {
  if (e.target.classList.contains('browse-link')) return;
  fileInput.click();
});
fileInput.addEventListener('change', () => {
  if (fileInput.files[0]) handleFileSelected(fileInput.files[0]);
});

function handleFileSelected(file) {
  fileNameDisp.textContent = file.name;
  fileSizeDisp.textContent = `${(file.size / (1024 * 1024)).toFixed(2)} MB`;
  fileInfoBar.style.display = 'flex';
  fileInfoBar._file = file;
  // Reset results
  resultsArea.style.display = 'none';
  consoleSection.style.display = 'none';
  consoleInner.innerHTML = '';
  currentResults = null;
}


// ══════════════════════════════════════════════════════════════════
// ANALYZE BUTTON
// ══════════════════════════════════════════════════════════════════
btnAnalyze.addEventListener('click', async () => {
  const file = fileInfoBar._file;
  if (!file) return;
  await runAnalysis(file);
});


// ══════════════════════════════════════════════════════════════════
// CONSOLE LOGGING
// ══════════════════════════════════════════════════════════════════
function consoleLog(msg, cls = 'log-info', delay = 0) {
  const line = document.createElement('div');
  line.className = `console-line ${cls}`;
  const ts = new Date().toLocaleTimeString('en-IN', { hour12: false });
  line.textContent = `[${ts}] ${msg}`;
  consoleInner.appendChild(line);
  const box = document.getElementById('console-box');
  box.scrollTop = box.scrollHeight;
  return Promise.resolve();
}


// ══════════════════════════════════════════════════════════════════
// MAIN ANALYSIS PIPELINE
// ══════════════════════════════════════════════════════════════════
async function runAnalysis(file) {
  // UI: show console, disable button
  consoleSection.style.display = 'block';
  consoleBadge.className = 'section-badge running';
  consoleBadge.textContent = 'RUNNING';
  btnAnalyze.disabled = true;
  btnAnalyze.innerHTML = '<span class="spinner"></span><span class="btn-text">ANALYZING...</span>';
  resultsArea.style.display = 'none';
  consoleInner.innerHTML = '';

  await consoleLog('━━━━ FORENSICS INTEL SYSTEM — ANALYSIS START ━━━━', 'log-section');
  await consoleLog(`Target: ${file.name} (${(file.size/1048576).toFixed(2)} MB)`, 'log-info', 80);
  await consoleLog('Uploading file to analysis backend...', 'log-info', 200);

  const formData = new FormData();
  formData.append('file', file);

  const caseSelect = document.getElementById('case-attach-select');
  if (caseSelect && caseSelect.value) {
    formData.append('case_id', caseSelect.value);
  }
  if (currentOfficer.name) {
    formData.append('officer_name', currentOfficer.name);
    formData.append('badge_number', currentOfficer.badge);
  }

  let data;
  try {
    await consoleLog('Running multi-source malware intelligence pipeline...', 'log-info', 300);
    await consoleLog('  Stage 1: Local unpack and lead extraction...', 'log-info', 200);
    await consoleLog('  Stage 2: VirusTotal hash / reputation / sandbox evidence...', 'log-info', 180);
    await consoleLog('  Stage 3: Hybrid Analysis runtime evidence and contacted infrastructure...', 'log-info', 220);
    await consoleLog('  Stage 4: Correlating static leads with runtime communications...', 'log-info', 180);
    await consoleLog('  Stage 5: Weighted score fusion across all available providers...', 'log-info', 180);

    const resp = await fetch('/api/analyze', { method: 'POST', body: formData });
    data = await resp.json();

    if (data.error || data.status === 'error') {
      await consoleLog(`ERROR: ${data.error}`, 'log-error');
      consoleBadge.className = 'section-badge';
      consoleBadge.style.background = 'rgba(255,0,60,0.15)';
      consoleBadge.style.color = 'var(--red)';
      consoleBadge.style.border = '1px solid rgba(255,0,60,0.4)';
      consoleBadge.textContent = 'FAILED';
      btnAnalyze.disabled = false;
      btnAnalyze.innerHTML = '<span class="btn-text">⚡ ANALYZE FILE</span>';
      return;
    }

    // Pipeline stages
    const stages = data.analysis_stages || [];
    if (stages.includes('virustotal_hash_lookup')) await consoleLog('✓ VirusTotal hash lookup — COMPLETE', 'log-success', 100);
    if (stages.includes('virustotal_file_upload')) await consoleLog('✓ Unknown hash uploaded to VirusTotal — SUBMITTED', 'log-success', 100);
    if (stages.includes('virustotal_static_multiscan')) await consoleLog('✓ VirusTotal static multi-engine scan — AVAILABLE', 'log-success', 100);
    if (stages.includes('virustotal_dynamic_sandbox')) await consoleLog('✓ VirusTotal dynamic sandbox evidence — AVAILABLE', 'log-success', 100);
    if (stages.includes('hybrid_hash_lookup')) await consoleLog('✓ Hybrid Analysis hash lookup — COMPLETE', 'log-success', 100);
    if (stages.includes('hybrid_file_submit')) await consoleLog('✓ Hybrid Analysis detonation submit — SUBMITTED', 'log-success', 100);
    if (stages.includes('hybrid_summary')) await consoleLog('✓ Hybrid Analysis runtime summary — AVAILABLE', 'log-success', 100);
    if (stages.includes('local_apk_unpack')) await consoleLog('✓ Local APK unpack — COMPLETE', 'log-success', 100);
    if (stages.includes('local_static_enrichment')) await consoleLog('✓ Local free scan — IOC and heuristic enrichment complete', 'log-success', 100);
    const tools = data.tool_results || [];
    const unavailable = tools.filter(t => t.status === 'unavailable').map(t => t.name);
    const ranTools = tools.filter(t => t.status === 'ok').map(t => t.name);
    const failedTools = tools
      .filter(t => t.status === 'error' || t.status === 'timeout')
      .map(t => `${t.name}:${t.status}${t.error ? ` (${t.error.substring(0, 140)})` : ''}`);
    if (ranTools.length) {
      await consoleLog(`✓ Analyzer consensus: ${ranTools.join(', ')}`, 'log-info', 80);
    }
    if (unavailable.length) {
      await consoleLog(`  Optional tools not installed: ${unavailable.join(', ')}`, 'log-info', 80);
    }
    if (failedTools.length) {
      await consoleLog(`⚠ Tool issues: ${failedTools.join(', ')}`, 'log-warn', 80);
    }

    await consoleLog(`✓ Type: ${data.metadata?.file_type || data.analysis_kind || 'N/A'}`, 'log-success', 100);
    await consoleLog(`✓ Name: ${data.metadata?.meaningful_name || data.file_info?.filename || 'N/A'}`, 'log-success', 80);
    if (data.metadata?.threat_verdict) await consoleLog(`✓ VT verdict: ${data.metadata.threat_verdict}`, 'log-info', 100);
    if (data.metadata?.hybrid_verdict) await consoleLog(`✓ Hybrid verdict: ${data.metadata.hybrid_verdict}`, 'log-info', 100);

    // DEX / Native info
    const dexCount = data.dex_info?.total_count || 0;
    const libCount = (data.native_libs || []).length;
    if (dexCount > 0) await consoleLog(`  → ${dexCount} DEX file(s) ${data.dex_info?.multidex ? '(MULTI-DEX)' : ''}`, 'log-info', 80);
    if (libCount > 0) await consoleLog(`  → ${libCount} native .so library(ies) bundled`, 'log-info', 80);

    // Assets
    const suspAssets = (data.asset_inventory?.suspicious_files || []).length;
    if (suspAssets > 0) await consoleLog(`⚠ ${suspAssets} suspicious payload(s) in assets/`, 'log-warn', 100);

    await consoleLog('Mapping corroborated runtime infrastructure and extracted leads...', 'log-info', 200);

    const iocCount = data.iocs?.length || 0;
    if (iocCount > 0) {
      await consoleLog(`⚠ ALERT: ${iocCount} IOC(s) detected!`, 'log-warn', 150);
      for (const ioc of (data.iocs || []).slice(0, 5)) {
        await consoleLog(`  [${ioc.severity}] ${ioc.label}: ${ioc.value.substring(0, 60)}`, 
          ioc.severity === 'CRITICAL' ? 'log-error' : ioc.severity === 'HIGH' ? 'log-warn' : 'log-info', 100);
      }
      if (iocCount > 5) await consoleLog(`  ... and ${iocCount - 5} more`, 'log-info', 80);
    } else {
      await consoleLog('✓ No hardcoded IOCs found in string analysis', 'log-success', 150);
    }

    // Permission analysis
    const dangerCount = data.dangerous_permissions?.length || 0;
    if (dangerCount > 0) {
      await consoleLog(`⚠ ${dangerCount} dangerous permission(s) flagged`, 'log-warn', 150);
      for (const p of (data.dangerous_permissions || []).filter(p => p.severity === 'CRITICAL').slice(0, 4)) {
        await consoleLog(`  [CRITICAL] ${p.short}`, 'log-error', 80);
      }
    }

    // Threat indicators
    const indCount = (data.threat_indicators || []).length;
    if (indCount > 0) {
      await consoleLog(`⚠ ${indCount} threat indicator(s) — behavioral heuristics triggered`, 'log-warn', 100);
    }

    // Telegram tokens
    const tgTokens = data.telegram_tokens_found || [];
    if (tgTokens.length > 0) {
      await consoleLog(`🚨 TELEGRAM BOT TOKEN(S) DETECTED: ${tgTokens.length} token(s) found!`, 'log-error', 150);
      await consoleLog('→ C2 Takedown Intelligence panel ready for live query', 'log-warn', 100);
    }

    // Network flows
    const flowCount = (data.network_flows || []).length;
    if (flowCount > 0) {
      await consoleLog(`✓ Mapped ${flowCount} data exfiltration flow(s)`, 'log-info', 100);
    }

    await consoleLog(`Threat Score: ${data.threat_score}/100`, 
      data.threat_score >= 70 ? 'log-error' : data.threat_score >= 40 ? 'log-warn' : 'log-success', 150);

    await consoleLog('━━━━ ANALYSIS COMPLETE ━━━━', 'log-section', 150);

  } catch (err) {
    await consoleLog(`NETWORK ERROR: ${err.message}`, 'log-error');
    btnAnalyze.disabled = false;
    btnAnalyze.innerHTML = '<span class="btn-text">⚡ ANALYZE FILE</span>';
    return;
  }

  consoleBadge.className = 'section-badge done';
  consoleBadge.textContent = 'COMPLETE';
  btnAnalyze.disabled = false;
  btnAnalyze.innerHTML = '<span class="btn-text">⚡ ANALYZE FILE</span>';

  currentResults = data;
  allIOCs = data.iocs || [];
  renderResults(data);
  if (document.getElementById('nav-briefing')?.classList.contains('active') || document.getElementById('brief-source-mode')?.value === 'active_analysis') {
    hydrateBriefingWorkspace();
  }
}


// ══════════════════════════════════════════════════════════════════
// RENDER RESULTS
// ══════════════════════════════════════════════════════════════════
function renderResults(data) {
  resultsArea.style.display = 'block';
  resultsArea.scrollIntoView({ behavior: 'smooth', block: 'start' });

  renderThreatScore(data.threat_score || 0);
  renderMetadata(data);
  renderHashes(data);
  renderProviderConsensus(data);
  renderInvestigationSnapshot(data);
  renderThreatIndicators(data.threat_indicators || []);
  renderPermissions(data.dangerous_permissions || []);
  renderIOCs(allIOCs);
  renderNetworkFlows(data.network_flows || []);
  renderInvestigationLeads(data.investigation_leads || []);
  renderLeadCorroboration(data.lead_corroboration || []);
  renderTelegramSection(data.telegram_tokens_found || []);
  renderComponents(data.components || {});
  renderIntentFilters(data.intent_filters || []);
  renderDexInfo(data.dex_info || {});
  renderNativeLibs(data.native_libs || []);
  renderAssetInventory(data.asset_inventory || {});
  renderCertInfo(data.cert_info || {}, data.metadata?.certificate || null);
  renderPipelineStatus(data.analysis_stages || [], data.sandbox_info || '', data.tool_results || []);

  const attachSection = document.getElementById('attach-result-section');
  if (attachSection) {
    attachSection.style.display = 'block';
    const successMsg = document.getElementById('attach-success-msg');
    if (successMsg) successMsg.style.display = 'none';
  }
}

function renderNetworkFlows(flows) {
  const section = document.getElementById('network-flows-section');
  const count = document.getElementById('flows-count');
  const list = document.getElementById('flows-list');
  
  if (flows.length === 0) {
    section.style.display = 'none';
    return;
  }
  
  section.style.display = 'block';
  count.textContent = flows.length;
  count.className = flows.some(f => f.severity === 'CRITICAL') ? 'card-count critical' : 'card-count';
  
  const ICONS = {
    'Telegram Bot C2 Channel': '🤖',
    'Firebase Realtime Database': '🗄️',
    'Firebase Cloud Storage': '📦',
    'Custom C2 / Remote Web Server': '🌐',
    'Hardcoded Server IP Address': '🖥️',
    'WhatsApp Redirect Target': '💬',
    'SMS Forward Target Number': '📲',
    'Discord C2 Webhook Channel': '💬',
    'Ngrok Proxied Tunnel Server': '🚇',
    'Scammer UPI Virtual Payment Address': '💳',
    'GitHub Raw Payload Host': '🐙',
    'Pastebin Raw Payload Host': '📋',
    'Crypto Wallet Target': '🪙'
  };

  list.innerHTML = flows.map(f => {
    const icon = ICONS[f.destination_type] || '📡';
    return `
      <div class="flow-card ${f.severity}">
        <div class="flow-icon-wrap">${icon}</div>
        <div class="flow-content">
          <div class="flow-path">
            <span>${escHtml(f.source)}</span>
            <span class="flow-arrow">➔</span>
            <span class="flow-dest-type">${escHtml(f.destination_type)}</span>
          </div>
          <div class="flow-dest-val">${escHtml(f.destination)}</div>
          <div class="flow-desc">${escHtml(f.description)}</div>
          ${f.link ? `<a href="${escAttr(f.link)}" target="_blank" class="btn-flow-link">🔗 Query Endpoint</a>` : ''}
        </div>
      </div>
    `;
  }).join('');
}

function renderInvestigationLeads(groups) {
  const section = document.getElementById('investigation-leads-section');
  const count = document.getElementById('leads-count');
  const grid = document.getElementById('investigation-leads-grid');

  const total = groups.reduce((sum, group) => sum + ((group.items || []).length), 0);
  if (!total) {
    section.style.display = 'none';
    return;
  }

  section.style.display = 'block';
  count.textContent = total;
  grid.innerHTML = groups.map(group => `
    <div class="lead-group">
      <div class="lead-group-title">${escHtml(group.label || group.key)}</div>
      <div class="lead-group-items">
        ${(group.items || []).map(item => `
          <div class="lead-item">
            <div class="lead-item-head">
              <span>${escHtml(item.label || item.type)}</span>
              <span class="lead-severity">${escHtml((item.confidence || item.severity || 'unknown').toUpperCase())}</span>
            </div>
            <div class="lead-item-value">${escHtml(item.value || '')}</div>
            ${item.reason ? `<div class="lead-item-reason">${escHtml(item.reason)}</div>` : ''}
            ${(item.sources || []).length ? `<div class="lead-item-sources">${item.sources.map(src => `<span>${escHtml(src)}</span>`).join('')}</div>` : ''}
          </div>
        `).join('')}
      </div>
    </div>
  `).join('');
}

function renderLeadCorroboration(items) {
  const section = document.getElementById('lead-corroboration-section');
  const count = document.getElementById('corroboration-count');
  const list = document.getElementById('lead-corroboration-list');

  if (!items || items.length === 0) {
    section.style.display = 'none';
    return;
  }

  section.style.display = 'block';
  count.textContent = items.length;
  list.innerHTML = items.map(item => `
    <div class="corroboration-item ${escHtml((item.severity || 'LOW').toLowerCase())}">
      <div class="corroboration-main">
        <div class="corroboration-label">${escHtml(item.label || item.type || 'Lead')}</div>
        <div class="corroboration-value">${escHtml(item.value || '')}</div>
        ${item.reason ? `<div class="corroboration-reason">${escHtml(item.reason)}</div>` : ''}
      </div>
      <div class="corroboration-side">
        <div class="corroboration-confidence">${escHtml((item.confidence || 'unknown').toUpperCase())}</div>
        <div class="corroboration-sources">${(item.sources || []).map(src => `<span>${escHtml(src)}</span>`).join('')}</div>
      </div>
    </div>
  `).join('');
}


// ── Threat Score ──────────────────────────────────────────────────
function renderThreatScore(score) {
  const numEl    = document.getElementById('threat-score-num');
  const labelEl  = document.getElementById('threat-score-label');
  const fill     = document.getElementById('gauge-fill');
  const needle   = document.getElementById('gauge-needle');

  // Animate counter
  let current = 0;
  const interval = setInterval(() => {
    current = Math.min(current + Math.ceil(score / 30), score);
    numEl.textContent = current;
    // Gauge: path length = 251, score 0→100 maps to dashoffset 251→0
    const offset = 251 - (current / 100) * 251;
    fill.style.strokeDashoffset = offset;
    // Needle: -90deg (left) to +90deg (right)
    const angle = -90 + (current / 100) * 180;
    needle.setAttribute('transform', `rotate(${angle}, 100, 100)`);
    if (current >= score) {
      clearInterval(interval);
      // Color score number
      if (score >= 70) { numEl.style.color = 'var(--red)'; numEl.style.textShadow = '0 0 20px var(--red)'; }
      else if (score >= 40) { numEl.style.color = 'var(--amber)'; numEl.style.textShadow = '0 0 20px var(--amber)'; }
    }
  }, 40);

  if (score >= 75)      { labelEl.textContent = '🚨 CRITICAL THREAT'; labelEl.style.color = 'var(--red)'; }
  else if (score >= 50) { labelEl.textContent = '⚠ HIGH RISK'; labelEl.style.color = 'var(--amber)'; }
  else if (score >= 25) { labelEl.textContent = '⚡ MEDIUM RISK'; labelEl.style.color = 'var(--blue)'; }
  else                  { labelEl.textContent = '✓ LOW RISK'; labelEl.style.color = 'var(--green)'; }
}


// ── Metadata ──────────────────────────────────────────────────────
function renderMetadata(data) {
  const grid = document.getElementById('meta-grid');
  const meta = data.metadata || {};
  const fi   = data.file_info || {};

  const providers = data.providers || [];
  const isVT = providers.includes('VirusTotal') || data.analysis_kind === 'virustotal';
  const isHybrid = providers.includes('Hybrid Analysis');
  const isAndroid = data.analysis_kind === 'apk' || data.analysis_kind === 'apk_bundle' || !!(meta.package && meta.package !== 'N/A');
  const fields = (isVT || isHybrid) ? [
    ['File Name',    fi.filename || 'N/A'],
    ['VT Name',      meta.meaningful_name || 'N/A'],
    ['File Type',    meta.file_type || 'N/A'],
    ['Providers',    providers.join(', ') || 'Local'],
    ['VT Verdict',   meta.threat_verdict || 'N/A'],
    ['Hybrid Verdict', meta.hybrid_verdict || 'N/A'],
    ['Hybrid Score', meta.hybrid_threat_score ?? 'N/A'],
    ['First Seen',   meta.first_seen || 'N/A'],
    ['Last Analysis', meta.last_analysis || meta.hybrid_analysis_start_time || 'N/A'],
    ['Submissions',  meta.times_submitted ?? 'N/A'],
    ['Reputation',   meta.reputation ?? 'N/A'],
    ['File Size',    fi.size_human || 'N/A'],
  ] : isAndroid ? [
    ['Package',      meta.package || 'N/A'],
    ['App Name',     meta.app_name || 'N/A'],
    ['Version',      `${meta.version_name || '?'} (${meta.version_code || '?'})`],
    ['Min SDK',      meta.min_sdk || 'N/A'],
    ['Target SDK',   meta.target_sdk || 'N/A'],
    ['File Size',    fi.size_human || 'N/A'],
    ['Strings',      data.string_count?.toLocaleString() || '0'],
    ['Classes',      data.class_count?.toLocaleString() || '0'],
  ] : [
    ['File Name',    fi.filename || 'N/A'],
    ['File Type',    meta.file_type || fi.mime_guess || 'N/A'],
    ['Extension',    fi.extension || 'N/A'],
    ['File Size',    fi.size_human || 'N/A'],
    ['Strings',      data.string_count?.toLocaleString() || '0'],
    ['Verdict',      data.verdict?.level || 'N/A'],
  ];

  grid.innerHTML = fields.map(([label, value]) => `
    <div class="meta-item">
      <div class="meta-item-label">${label}</div>
      <div class="meta-item-value">${escHtml(String(value))}</div>
    </div>
  `).join('');
}


// ── Hashes ────────────────────────────────────────────────────────
function renderHashes(data) {
  const list   = document.getElementById('hash-list');
  const hashes = data.file_info?.hashes || {};
  list.innerHTML = ['md5', 'sha1', 'sha256'].map(algo => `
    <div class="hash-item">
      <div class="hash-label">${algo.toUpperCase()}</div>
      <div class="hash-value">${escHtml(hashes[algo] || 'N/A')}</div>
    </div>
  `).join('');
}

function renderProviderConsensus(data) {
  const wrap = document.getElementById('provider-consensus');
  const providers = data.providers || ['Local'];
  const meta = data.metadata || {};
  const rows = [
    ['Providers', providers.join(', ')],
    ['Final Verdict', data.verdict?.level || 'N/A'],
    ['VirusTotal', meta.threat_verdict || 'No cloud verdict'],
    ['Hybrid', meta.hybrid_verdict || 'No runtime verdict'],
    ['Local', data.local_analysis?.score ? `${data.local_analysis.score}/100 local evidence` : 'Static lead extraction only'],
  ];
  wrap.innerHTML = rows.map(([label, value]) => `
    <div class="consensus-row">
      <span>${escHtml(label)}</span>
      <strong>${escHtml(String(value))}</strong>
    </div>
  `).join('');
}

function renderInvestigationSnapshot(data) {
  const wrap = document.getElementById('snapshot-grid');
  const leads = data.investigation_leads || [];
  const corroborated = (data.lead_corroboration || []).filter(item => (item.sources || []).length > 1).length;
  const activeIocs = (data.iocs || []).filter(item => item.confidence === 'active').length;
  const runtimeInfra = (data.iocs || []).filter(item =>
    ['domain', 'ip_address', 'generic_url', 'dropped_file'].includes(item.type) &&
    (item.sources || []).includes('Hybrid Analysis')
  ).length;
  const leadCounts = Object.fromEntries(leads.map(group => [group.key, (group.items || []).length]));
  const cards = [
    ['Corroborated Leads', corroborated],
    ['Active Leads', activeIocs],
    ['Hybrid Runtime Infra', runtimeInfra],
    ['Infrastructure', leadCounts.infra || 0],
    ['Accounts / Handles', leadCounts.accounts || 0],
    ['Phone / Messaging', leadCounts.contacts || 0],
  ];
  wrap.innerHTML = cards.map(([label, value]) => `
    <div class="snapshot-item">
      <span>${escHtml(label)}</span>
      <strong>${escHtml(String(value))}</strong>
    </div>
  `).join('');
}


// ── Threat Indicators ─────────────────────────────────────────────
function renderThreatIndicators(indicators) {
  const section = document.getElementById('threat-indicators-section');
  const grid    = document.getElementById('indicators-grid');
  const count   = document.getElementById('threat-ind-count');

  if (indicators.length === 0) { section.style.display = 'none'; return; }
  section.style.display = 'block';
  count.textContent = indicators.length;

  const ICONS = {
    SMS_INTERCEPTION:      '📩',
    SMS_FORWARD:           '📤',
    SMS_BROADCAST_RECEIVER:'📡',
    BOOT_PERSISTENCE:      '🔄',
    OVERLAY_ATTACK:        '🎭',
    ACCESSIBILITY_ABUSE:   '♿',
    OBFUSCATED_CODE:       '🔒',
    DROPPER:               '💉',
    ZIP_TAMPERING:         '🛡',
    HEADER_DISCREPANCY:    '🧬',
    MANIFEST_TAMPERING:    '📜',
    HIDDEN_PAYLOAD:        '💣',
    SUSPICIOUS_NATIVE_LIB: '🔧',
    DEVICE_ADMIN:          '🔑',
    NOTIFICATION_STEAL:    '🔔',
    HEAVY_MULTIDEX:        '📦',
    CUSTOM_URL_SCHEME:     '🔗',
  };

  grid.innerHTML = indicators.map(ind => `
    <div class="indicator-item ${ind.severity}">
      <div class="ind-icon">${ICONS[ind.type] || '⚠'}</div>
      <div>
        <div class="ind-label">${escHtml(ind.label)}</div>
        <div class="ind-detail">${escHtml(ind.detail)}</div>
      </div>
    </div>
  `).join('');
}


// ── Permissions ───────────────────────────────────────────────────
function renderPermissions(perms) {
  const section = document.getElementById('perms-section');
  const grid    = document.getElementById('perms-grid');
  const count   = document.getElementById('perms-count');

  if (perms.length === 0) { section.style.display = 'none'; return; }
  section.style.display = 'block';
  count.textContent = perms.length;
  count.className   = perms.some(p => p.severity === 'CRITICAL') ? 'card-count critical' : 'card-count';

  grid.innerHTML = perms.map(p => `
    <div class="perm-item ${p.severity}">
      <div class="perm-sev-badge">${p.severity}</div>
      <div class="perm-info">
        <div class="perm-short">${escHtml(p.short)}</div>
        <div class="perm-desc">${escHtml(p.description)}</div>
      </div>
    </div>
  `).join('');
}


// ── IOCs ──────────────────────────────────────────────────────────
function renderIOCs(iocs) {
  const section  = document.getElementById('iocs-section');
  const list     = document.getElementById('iocs-list');
  const countEl  = document.getElementById('iocs-count');

  if (iocs.length === 0) { section.style.display = 'none'; return; }
  section.style.display = 'block';

  // Filter
  const filtered = currentFilter === 'all' ? iocs
    : iocs.filter(i => {
        if (currentFilter === 'ip_address') return i.type === 'ip_address' || i.type === 'generic_url';
        return i.type === currentFilter;
      });

  countEl.textContent = filtered.length;
  countEl.className   = filtered.some(i => i.severity === 'CRITICAL') ? 'card-count critical' : 'card-count';

  list.innerHTML = filtered.map((ioc, idx) => {
    const isTg = ioc.type === 'telegram_token';
    const confidence = ioc.confidence || 'unknown';
    return `
    <div class="ioc-item ${ioc.severity}" data-ioc-idx="${idx}">
      <div class="ioc-sev">${confidence.toUpperCase()}</div>
      <div class="ioc-body">
        <div class="ioc-label">${escHtml(ioc.label)} <span style="color:var(--text-dim);font-size:0.68rem">${escHtml(ioc.severity)}</span></div>
        <div class="ioc-value">${escHtml(ioc.value)}</div>
        ${ioc.evidence_reason ? `<div class="ioc-context">${escHtml(ioc.evidence_reason)}</div>` : ''}
        ${ioc.context && ioc.context !== ioc.value
          ? `<div class="ioc-context">ctx: ${escHtml(ioc.context.substring(0, 180))}</div>` : ''}
      </div>
      <div class="ioc-actions">
        <button class="btn-copy" onclick="copyToClipboard('${escAttr(ioc.value)}', this)">⎘ Copy</button>
        ${isTg ? `<button class="btn-tg-autofill" onclick="autofillToken('${escAttr(ioc.value)}')">🤖 Query C2</button>` : ''}
      </div>
    </div>
  `}).join('');
}

// Tab filtering
document.getElementById('ioc-tabs').addEventListener('click', e => {
  if (!e.target.classList.contains('ioc-tab')) return;
  document.querySelectorAll('.ioc-tab').forEach(t => t.classList.remove('active'));
  e.target.classList.add('active');
  currentFilter = e.target.dataset.filter;
  renderIOCs(allIOCs);
});


// ── Telegram Section ──────────────────────────────────────────────
function renderTelegramSection(tokens) {
  const section = document.getElementById('telegram-section');
  if (tokens.length === 0) { section.style.display = 'none'; return; }
  section.style.display = 'block';
  selectedToken = tokens[0];

  const tokenSelect = document.getElementById('telegram-token-select');
  tokenSelect.innerHTML = tokens.map((tok, i) => `
    <div class="tg-token-option ${i === 0 ? 'selected' : ''}" onclick="selectToken('${escAttr(tok)}', this)">
      <div class="tg-token-radio"></div>
      <div class="tg-token-val">${escHtml(tok)}</div>
    </div>
  `).join('');
}

window.selectToken = function(token, el) {
  document.querySelectorAll('.tg-token-option').forEach(o => o.classList.remove('selected'));
  el.classList.add('selected');
  selectedToken = token;
};

window.autofillToken = function(token) {
  selectedToken = token;
  document.querySelectorAll('.tg-token-option').forEach(o => {
    if (o.querySelector('.tg-token-val').textContent === token) {
      o.classList.add('selected');
    } else {
      o.classList.remove('selected');
    }
  });
  document.getElementById('telegram-section').scrollIntoView({ behavior: 'smooth' });
};

document.getElementById('btn-tg-query').addEventListener('click', async () => {
  if (!selectedToken) return;
  const btn = document.getElementById('btn-tg-query');
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner"></span> QUERYING TELEGRAM API...';

  const resultsDiv = document.getElementById('telegram-intel-results');
  resultsDiv.style.display = 'none';
  resultsDiv.innerHTML = '';

  try {
    const resp = await fetch('/api/telegram/query', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: selectedToken }),
    });
    const intel = await resp.json();
    renderTelegramIntel(intel, resultsDiv);
  } catch (err) {
    resultsDiv.innerHTML = `<div class="tg-error">Network error: ${escHtml(err.message)}</div>`;
  } finally {
    resultsDiv.style.display = 'block';
    btn.disabled = false;
    btn.innerHTML = '⚡ QUERY TELEGRAM API NOW';
  }
});

function renderTelegramIntel(intel, container) {
  if (intel.error) {
    container.innerHTML = `
      <div class="tg-error">
        ⚠ Token query failed: ${escHtml(intel.error)}<br><br>
        This may mean the bot has been deleted, token revoked, or is invalid. Save the token itself as evidence.
      </div>`;
    return;
  }

  const bot = intel.bot_info || {};
  const chats = intel.chats || [];
  const senders = intel.senders || [];
  const groups = intel.groups || [];

  container.innerHTML = `
    <div class="tg-intel-grid">
      <!-- Bot Identity -->
      <div class="tg-panel">
        <div class="tg-panel-title">🤖 BOT IDENTITY</div>
        ${kv('Bot ID',       bot.id)}
        ${kv('Username',     bot.username ? '@' + bot.username : 'N/A')}
        ${kv('First Name',   bot.first_name)}
        ${kv('Is Bot',       bot.is_bot ? 'YES' : 'NO')}
        ${kv('Token',        intel.token)}
      </div>

      <!-- Active Chats -->
      <div class="tg-panel">
        <div class="tg-panel-title">💬 ACTIVE CHATS (${chats.length})</div>
        ${chats.length === 0
          ? '<div class="tg-user-item" style="color:var(--text-dim)">No recent chats — updates may have been cleared</div>'
          : chats.map(c => `
            <div class="tg-user-item">
              <div class="tg-user-id">Chat ID: ${escHtml(String(c.chat_id))}</div>
              <div class="tg-user-name">
                Type: ${escHtml(c.type)} ${c.title ? '| ' + escHtml(c.title) : ''} ${c.username ? '| @' + escHtml(c.username) : ''}
              </div>
            </div>`).join('')}
      </div>

      <!-- Sender Accounts -->
      <div class="tg-panel">
        <div class="tg-panel-title">👤 OPERATOR ACCOUNTS (${senders.length})</div>
        ${senders.length === 0
          ? '<div class="tg-user-item" style="color:var(--text-dim)">No sender data available</div>'
          : senders.map(s => `
            <div class="tg-user-item">
              <div class="tg-user-id">User ID: ${escHtml(String(s.user_id))}</div>
              <div class="tg-user-name">
                ${escHtml([s.first_name, s.last_name].filter(Boolean).join(' ') || 'N/A')}
                ${s.username ? ' | @' + escHtml(s.username) : ''}
                ${s.is_bot ? ' [BOT]' : ''}
              </div>
            </div>`).join('')}
      </div>

      ${groups.length > 0 ? `
      <!-- Groups -->
      <div class="tg-panel">
        <div class="tg-panel-title">👥 GROUPS / CHANNELS (${groups.length})</div>
        ${groups.map(g => `
          <div class="tg-user-item">
            <div class="tg-user-id">${escHtml(g.type.toUpperCase())}: ${escHtml(g.title || 'Unnamed')}</div>
            <div class="tg-user-name">
              ID: ${escHtml(String(g.chat_id))}
              ${g.username ? ' | @' + escHtml(g.username) : ''}
            </div>
          </div>`).join('')}
      </div>` : ''}
    </div>
  `;
}

function kv(key, val) {
  return `<div class="tg-kv"><div class="tg-kv-key">${key}</div><div class="tg-kv-val">${escHtml(String(val ?? 'N/A'))}</div></div>`;
}


// ── Components ────────────────────────────────────────────────────
function renderComponents(comps) {
  const section = document.getElementById('components-section');
  const grid    = document.getElementById('components-grid');

  const panels = [
    { key: 'services',   label: '⚙ SERVICES',    icon: '⚙' },
    { key: 'receivers',  label: '📡 RECEIVERS',   icon: '📡' },
    { key: 'activities', label: '🖥 ACTIVITIES',   icon: '🖥' },
    { key: 'providers',  label: '🗄 PROVIDERS',   icon: '🗄' },
  ];

  const hasAny = panels.some(p => (comps[p.key] || []).length > 0);
  if (!hasAny) { section.style.display = 'none'; return; }
  section.style.display = 'block';

  grid.innerHTML = panels.map(p => {
    const items = comps[p.key] || [];
    if (items.length === 0) return '';
    return `
      <div class="comp-panel">
        <div class="comp-panel-title">
          <span>${p.label}</span>
          <span style="color:var(--text-dim)">${items.length}</span>
        </div>
        ${items.slice(0, 15).map(name => `
          <div class="comp-item">${escHtml(name.split('.').pop())} <span style="color:var(--text-dim);font-size:0.65rem">${escHtml(name)}</span></div>
        `).join('')}
        ${items.length > 15 ? `<div class="comp-item" style="color:var(--text-dim)">... +${items.length - 15} more</div>` : ''}
      </div>
    `;
  }).join('');
}


// ── Intent Filters ──────────────────────────────────────────────
function renderIntentFilters(filters) {
  const section = document.getElementById('intent-filters-section');
  const list = document.getElementById('intent-filters-list');
  const count = document.getElementById('intents-count');

  if (!filters || filters.length === 0) { section.style.display = 'none'; return; }
  section.style.display = 'block';
  count.textContent = filters.length;

  list.innerHTML = filters.slice(0, 30).map(f => {
    const actions = (f.actions || []).filter(Boolean);
    const schemes = (f.data_schemes || []);
    const isSmsRecv = actions.some(a => a.includes('SMS_RECEIVED'));
    const borderClass = isSmsRecv ? 'CRITICAL' : '';

    return `
      <div class="intent-filter-item ${borderClass}">
        <div class="intf-component">
          <span class="intf-type-badge">${escHtml(f.component_type || 'component')}</span>
          <span class="intf-name">${escHtml(f.component?.split('.')?.pop() || f.component || 'Unknown')}</span>
          <span class="intf-full" style="color:var(--text-dim);font-size:0.65rem;margin-left:6px">${escHtml(f.component || '')}</span>
        </div>
        <div class="intf-actions">
          ${actions.map(a => `<span class="intf-action-tag ${a.includes('SMS_RECEIVED') ? 'critical-tag' : ''}">${escHtml(a.split('.').pop())}</span>`).join('')}
        </div>
        ${schemes.length > 0 ? `<div class="intf-schemes">Schemes: ${schemes.map(s => `<span class="intf-scheme-tag">${escHtml(s.scheme || '')}${s.host ? '://' + escHtml(s.host) : ''}</span>`).join('')}</div>` : ''}
      </div>
    `;
  }).join('');

  if (filters.length > 30) {
    list.innerHTML += `<div style="color:var(--text-dim);padding:8px;font-size:0.75rem">... and ${filters.length - 30} more intent filters</div>`;
  }
}


// ── DEX Info ───────────────────────────────────────────────────
function renderDexInfo(dexInfo) {
  const section = document.getElementById('dex-info-section');
  const grid = document.getElementById('dex-info-grid');
  const count = document.getElementById('dex-count');

  const files = dexInfo.dex_files || [];
  if (files.length === 0) { section.style.display = 'none'; return; }

  section.style.display = 'block';
  count.textContent = files.length;
  if (dexInfo.multidex) count.className = 'card-count critical';

  grid.innerHTML = `
    <div class="dex-summary">
      <span class="dex-badge ${dexInfo.multidex ? 'multidex' : ''}">${dexInfo.multidex ? '⚠ MULTI-DEX' : 'SINGLE DEX'}</span>
      <span>${files.length} DEX file(s)</span>
    </div>
    <div class="dex-file-list">
      ${files.map(f => `
        <div class="dex-file-item">
          <span class="dex-filename">${escHtml(f.filename)}</span>
          <span class="dex-size">${escHtml(f.size_human || 'N/A')}</span>
          ${f.version ? `<span class="dex-version">DEX v${escHtml(f.version)}</span>` : ''}
        </div>
      `).join('')}
    </div>
  `;
}


// ── Native Libraries ──────────────────────────────────────────
function renderNativeLibs(libs) {
  const section = document.getElementById('native-libs-section');
  const list = document.getElementById('native-libs-list');
  const count = document.getElementById('libs-count');

  if (!libs || libs.length === 0) { section.style.display = 'none'; return; }

  section.style.display = 'block';
  count.textContent = libs.length;

  // Group by architecture
  const byArch = {};
  libs.forEach(l => {
    if (!byArch[l.arch]) byArch[l.arch] = [];
    byArch[l.arch].push(l);
  });

  list.innerHTML = Object.entries(byArch).map(([arch, archLibs]) => `
    <div class="lib-arch-group">
      <div class="lib-arch-title">📂 ${escHtml(arch)}</div>
      ${archLibs.map(l => `
        <div class="lib-item">
          <span class="lib-name">${escHtml(l.filename.split('/').pop())}</span>
          <span class="lib-size">${escHtml(l.size_human || 'N/A')}</span>
        </div>
      `).join('')}
    </div>
  `).join('');
}


// ── Asset Inventory ───────────────────────────────────────────
function renderAssetInventory(inventory) {
  const section = document.getElementById('asset-inventory-section');
  const list = document.getElementById('asset-inventory-list');
  const count = document.getElementById('assets-count');
  const alertEl = document.getElementById('asset-suspicious-alert');

  const files = inventory.files || [];
  if (files.length === 0) { section.style.display = 'none'; return; }

  section.style.display = 'block';
  count.textContent = inventory.total_count || files.length;

  // Suspicious files alert
  const suspicious = inventory.suspicious_files || [];
  if (suspicious.length > 0) {
    alertEl.style.display = 'block';
    alertEl.innerHTML = `
      <div class="asset-alert-icon">⚠</div>
      <div>
        <strong>${suspicious.length} suspicious file(s) detected in assets/</strong><br>
        ${suspicious.map(s => `<span class="susp-file">${escHtml(s.filename)} (${escHtml(s.reason || 'Unknown')})</span>`).join('<br>')}
      </div>
    `;
  } else {
    alertEl.style.display = 'none';
  }

  list.innerHTML = `
    <div class="asset-summary">Total: ${inventory.total_count || 0} files • ${escHtml(inventory.total_size_human || '0 B')}</div>
    <div class="asset-file-grid">
      ${files.slice(0, 40).map(f => `
        <div class="asset-file-item ${suspicious.some(s => s.filename === f.filename) ? 'suspicious' : ''}">
          <span class="asset-fname">${escHtml(f.filename.replace('assets/', ''))}</span>
          <span class="asset-fsize">${escHtml(f.size_human || 'N/A')}</span>
        </div>
      `).join('')}
    </div>
    ${files.length > 40 ? `<div style="color:var(--text-dim);padding:6px;font-size:0.7rem">... and ${files.length - 40} more files</div>` : ''}
  `;
}


// ── Certificate Info ──────────────────────────────────────────
function renderCertInfo(certZip, certMetadata) {
  const section = document.getElementById('cert-info-section');
  const grid = document.getElementById('cert-info-grid');

  const hasZip = certZip && (certZip.cert_files || certZip.entries_signed);
  const hasMetadata = certMetadata && (certMetadata.serial || certMetadata.issuer);

  if (!hasZip && !hasMetadata) { section.style.display = 'none'; return; }

  section.style.display = 'block';
  let html = '<div class="cert-grid-inner">';

  if (hasMetadata) {
    html += `
      <div class="cert-item"><span class="cert-label">Serial</span><span class="cert-value">${escHtml(certMetadata.serial || 'N/A')}</span></div>
      <div class="cert-item"><span class="cert-label">Issuer</span><span class="cert-value">${escHtml(certMetadata.issuer || 'N/A')}</span></div>
    `;
  }
  if (hasZip) {
    if (certZip.cert_files) {
      html += `<div class="cert-item"><span class="cert-label">Cert Files</span><span class="cert-value">${certZip.cert_files.map(f => escHtml(f)).join(', ')}</span></div>`;
    }
    if (certZip.entries_signed !== undefined) {
      html += `<div class="cert-item"><span class="cert-label">Entries Signed</span><span class="cert-value">${certZip.entries_signed}</span></div>`;
    }
  }
  html += '</div>';
  grid.innerHTML = html;
}


// ── Pipeline Status ───────────────────────────────────────────
function renderPipelineStatus(stages, sandboxInfo, toolResults = []) {
  const section = document.getElementById('pipeline-status-section');
  const grid = document.getElementById('pipeline-status-grid');

  section.style.display = 'block';

  const allStages = [
    { key: 'virustotal_hash_lookup', label: 'VirusTotal Hash Lookup', icon: '🔎' },
    { key: 'virustotal_file_upload', label: 'VirusTotal File Upload', icon: '⬆' },
    { key: 'virustotal_analysis_poll', label: 'VirusTotal Analysis Poll', icon: '⏱' },
    { key: 'virustotal_static_multiscan', label: 'Static Multi-Engine Scan', icon: '🧪' },
    { key: 'virustotal_dynamic_sandbox', label: 'Dynamic Sandbox Behaviour', icon: '🔬' },
    { key: 'virustotal_relationships', label: 'VT Behaviour Relationships', icon: '🌐' },
    { key: 'hybrid_hash_lookup', label: 'Hybrid Hash Lookup', icon: '🛰' },
    { key: 'hybrid_file_submit', label: 'Hybrid Detonation Submit', icon: '🧨' },
    { key: 'hybrid_analysis_poll', label: 'Hybrid Runtime Poll', icon: '⏱' },
    { key: 'hybrid_summary', label: 'Hybrid Runtime Summary', icon: '🧭' },
    { key: 'hybrid_analysis', label: 'Hybrid Analysis Intel', icon: '🧠' },
    { key: 'local_apk_unpack', label: 'Local APK Unpack', icon: '📱' },
    { key: 'local_static_enrichment', label: 'Local Free Enrichment', icon: '🧩' },
    { key: 'archive_inventory', label: 'Archive Inventory', icon: '📦' },
    { key: 'office_openxml', label: 'Office Analyzer', icon: '📄' },
    { key: 'oletools_macro', label: 'Macro Analysis', icon: '🧷' },
    { key: 'pe_static', label: 'PE Static Analysis', icon: '🪟' },
  ];
  const toolByName = Object.fromEntries((toolResults || []).map(t => [t.name, t]));

  grid.innerHTML = `
    <div class="pipeline-info">${escHtml(sandboxInfo)}</div>
    <div class="pipeline-stages">
      ${allStages.map(s => {
        const tool = toolByName[s.key];
        const unavailable = stages.includes(`${s.key}_unavailable`) || tool?.status === 'unavailable';
        const failed = tool?.status === 'error';
        const timedOut = tool?.status === 'timeout';
        const active = stages.includes(s.key) || tool?.status === 'ok';
        let cls = 'pipeline-stage';
        if (failed || timedOut) cls += ' stage-warn';
        else if (active) cls += ' stage-ok';
        else if (unavailable) cls += ' stage-skip';
        else cls += ' stage-skip';
        const status = failed ? 'FAILED' : timedOut ? 'TIMEOUT' : active ? '✓ RAN' : (unavailable ? 'UNAVAILABLE' : '— SKIPPED');
        const detail = tool?.error || tool?.reason || '';
        return `<div class="${cls}"><span>${s.icon}</span><span>${escHtml(s.label)}${detail ? `<small class="stage-detail">${escHtml(detail)}</small>` : ''}</span><span class="stage-status">${status}</span></div>`;
      }).join('')}
    </div>
  `;
}


// ══════════════════════════════════════════════════════════════════
// EXPORT
// ══════════════════════════════════════════════════════════════════
document.getElementById('btn-export-json').addEventListener('click', () => {
  if (!currentResults) return;
  const blob = new Blob([JSON.stringify(currentResults, null, 2)], { type: 'application/json' });
  const url  = URL.createObjectURL(blob);
  const a    = document.createElement('a');
  a.href     = url;
  a.download = `forensics_${currentResults.metadata?.package || 'report'}_${Date.now()}.json`;
  a.click();
  URL.revokeObjectURL(url);
});


// ══════════════════════════════════════════════════════════════════
// UTILITIES
// ══════════════════════════════════════════════════════════════════
window.copyToClipboard = function(text, btn) {
  navigator.clipboard.writeText(text).then(() => {
    const orig = btn.textContent;
    btn.textContent = '✓ Copied!';
    btn.style.color = 'var(--green)';
    setTimeout(() => { btn.textContent = orig; btn.style.color = ''; }, 1500);
  });
};

function escHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function escAttr(str) {
  return String(str).replace(/'/g, "\\'").replace(/"/g, '&quot;');
}

let currentOSINTReport = null;
let briefingWired = false;

function setupOSINT() {
  const aiBtn = document.getElementById('btn-google-ai-mode');
  if (aiBtn && !aiBtn._wired) {
    aiBtn._wired = true;
    aiBtn.addEventListener('click', openGoogleAIMode);
  }
}

function openGoogleAIMode() {
  const input = document.getElementById('osint-input');
  const text = (input?.value || '').trim();
  if (!text) {
    alert('Paste information first, then open it in Google AI Mode.');
    return;
  }
  const prompt = `Investigative OSINT summary for India cybercrime context. Find public web information, related reports, names, phone numbers, UPI IDs, emails, domains, IPs, and possible fraud links. Use caution and cite sources. Input: ${text}`;
  const url = `https://www.google.com/search?udm=50&q=${encodeURIComponent(prompt)}`;
  window.open(url, '_blank', 'noopener,noreferrer');
}

function populateOSINTTextareaFromReport(report) {
  const input = document.getElementById('osint-input');
  if (!input) return;
  const entities = (report.entities || []).map(e => `${e.label || e.type}: ${e.value}`);
  const actions = report.recommended_actions || [];
  const warnings = report.summary?.warnings || [];
  const sections = [
    entities.length ? `Recovered entities:\n${entities.join('\n')}` : '',
    actions.length ? `Recommended actions:\n${actions.join('\n')}` : '',
    warnings.length ? `Warnings:\n${warnings.join('\n')}` : '',
  ].filter(Boolean);
  input.value = sections.join('\n\n');
}

function setupBriefing() {
  if (briefingWired) return;
  briefingWired = true;

  const btnBrief = document.getElementById('btn-generate-brief');
  const btnCopy = document.getElementById('btn-copy-brief');
  const btnExport = document.getElementById('btn-export-brief');
  const btnRequests = document.getElementById('btn-build-requests');
  const sourceMode = document.getElementById('brief-source-mode');
  const caseSelect = document.getElementById('brief-case-select');
  const analysisSelect = document.getElementById('brief-analysis-select');

  if (btnBrief) {
    btnBrief.addEventListener('click', async () => {
      const output = document.getElementById('brief-output');
      if (!output) return;
      output.value = 'Building briefing...';
      try {
        output.value = await buildInvestigationBrief();
      } catch (err) {
        output.value = '';
        alert(err.message || 'Reasoning layer is not ready yet.');
      }
    });
  }

  if (btnCopy) {
    btnCopy.addEventListener('click', () => {
      const output = document.getElementById('brief-output');
      const text = (output?.value || '').trim();
      if (!text) {
        alert('Generate a brief first.');
        return;
      }
      navigator.clipboard.writeText(text).then(() => {
        const orig = btnCopy.textContent;
        btnCopy.textContent = 'Copied';
        setTimeout(() => { btnCopy.textContent = orig; }, 1200);
      });
    });
  }

  if (btnRequests) {
    btnRequests.addEventListener('click', async () => {
      await renderRequestPack();
      await renderEvidenceMatrix();
    });
  }

  if (btnExport) {
    btnExport.addEventListener('click', async () => {
      const output = document.getElementById('brief-output');
      let text = (output?.value || '').trim();
      if (!text) {
        if (output) output.value = 'Building briefing...';
        text = await buildInvestigationBrief();
        if (output) output.value = text;
      }
      const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `investigation_brief_${Date.now()}.txt`;
      a.click();
      URL.revokeObjectURL(url);
    });
  }

  if (sourceMode) {
    sourceMode.addEventListener('change', async () => {
      await refreshBriefingSourceControls();
      await hydrateBriefingWorkspace();
    });
  }
  if (caseSelect) {
    caseSelect.addEventListener('change', async () => {
      await refreshBriefingAnalysisOptions();
      await hydrateBriefingWorkspace();
    });
  }
  if (analysisSelect) {
    analysisSelect.addEventListener('change', async () => {
      await hydrateBriefingWorkspace();
    });
  }
}

async function buildInvestigationBrief() {
  const context = await getBriefingContext();
  const data = context.analysis;
  const caseData = context.caseData;
  const style = document.getElementById('brief-style-select')?.value || 'field';
  if (!data && !caseData) {
    return 'No active analysis or case is available. Run a scan or open a case first.';
  }

  const resp = await fetch('/api/briefing/generate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      analysis: data || null,
      case: caseData || null,
      style,
    }),
  });
  const payload = await resp.json();
  if (!resp.ok || !payload?.text) {
    throw new Error(payload?.error || 'Reasoning layer is not ready yet.');
  }
  return payload.text;
}

async function renderRequestPack() {
  const list = document.getElementById('request-pack-list');
  if (!list) return;
  const context = await getBriefingContext();
  const data = context.analysis;
  if (!data) {
    list.innerHTML = '<div class="briefing-empty">Run a scan or open a case with attached analyses first.</div>';
    return;
  }

  const requests = buildRequestTargets(data);
  if (!requests.length) {
    list.innerHTML = '<div class="briefing-empty">No service-request targets were inferred from the current evidence.</div>';
    return;
  }

  list.innerHTML = requests.map(item => `
    <div class="request-pack-item">
      <div class="request-pack-head">
        <strong>${escHtml(item.title)}</strong>
        <span>${escHtml(item.priority)}</span>
      </div>
      <div class="request-pack-body">${escHtml(item.reason)}</div>
      <ul class="request-pack-points">${item.ask.map(point => `<li>${escHtml(point)}</li>`).join('')}</ul>
    </div>
  `).join('');
}

async function renderEvidenceMatrix() {
  const wrap = document.getElementById('brief-evidence-matrix');
  if (!wrap) return;
  const context = await getBriefingContext();
  const data = context.analysis;
  if (!data) {
    wrap.innerHTML = '<div class="briefing-empty">Generate context from a scan or case to populate the evidence matrix.</div>';
    return;
  }
  const leads = data.lead_corroboration || [];
  const rows = [
    ['Cloud Providers', (data.providers || ['Local']).join(', ')],
    ['Threat Score', `${data.threat_score || 0}/100`],
    ['Verdict', data.verdict?.level || 'N/A'],
    ['Corroborated Leads', leads.filter(item => (item.sources || []).length > 1).length],
    ['Runtime Network', data.hybrid_analysis?.network_connections || (data.network_flows || []).length || 0],
    ['Request Targets', buildRequestTargets(data).length],
  ];
  const top = leads.slice(0, 8);
  wrap.innerHTML = `
    <div class="evidence-summary-grid">
      ${rows.map(([label, value]) => `<div class="snapshot-item"><span>${escHtml(label)}</span><strong>${escHtml(String(value))}</strong></div>`).join('')}
    </div>
    <div class="evidence-lead-list">
      ${top.length ? top.map(item => `
        <div class="evidence-lead-item">
          <div class="evidence-lead-head">
            <strong>${escHtml(item.label || item.type)}</strong>
            <span>${escHtml((item.confidence || 'unknown').toUpperCase())}</span>
          </div>
          <div class="evidence-lead-value">${escHtml(item.value || '')}</div>
          <div class="evidence-lead-sources">${(item.sources || []).map(src => `<span>${escHtml(src)}</span>`).join('')}</div>
        </div>
      `).join('') : '<div class="briefing-empty">No lead data available for the selected source.</div>'}
    </div>
  `;
}

function buildRequestTargets(data) {
  const iocs = data.iocs || [];
  const hasType = (type) => iocs.some(i => i.type === type);
  const requests = [];

  if (hasType('telegram_token')) {
    requests.push({
      title: 'Telegram Preservation / Bot Attribution',
      priority: 'High',
      reason: 'Telegram bot tokens or bot-control artifacts were found in the evidence.',
      ask: ['Preserve bot account metadata and creation history', 'Linked operator accounts and chat IDs', 'Recent access IP logs and API usage timestamps']
    });
  }
  if (hasType('firebase_rtdb') || hasType('firebase_storage') || hasType('google_api_key')) {
    requests.push({
      title: 'Google / Firebase Data Request',
      priority: 'High',
      reason: 'Firebase, Google API, or cloud storage artifacts were extracted.',
      ask: ['Project ownership and registration metadata', 'Access logs for database/storage objects', 'Linked billing accounts and recovery identifiers']
    });
  }
  if (hasType('domain') || hasType('generic_url') || hasType('ip_address') || hasType('ngrok_tunnel')) {
    requests.push({
      title: 'Hosting / Registrar / Tunnel Request',
      priority: 'High',
      reason: 'Runtime or hardcoded infrastructure was observed in the sample.',
      ask: ['Subscriber / registrant information', 'Server access logs and upstream IP history', 'Account creation, payment, and recovery artifacts']
    });
  }
  if (hasType('upi_address')) {
    requests.push({
      title: 'UPI / Bank Trace Request',
      priority: 'Critical',
      reason: 'A UPI payment destination was identified in the evidence set.',
      ask: ['Registered beneficiary KYC details', 'Device and login IP history for the handle', 'Linked settlement account and transaction counterparties']
    });
  }
  if (hasType('crypto_wallet')) {
    requests.push({
      title: 'Virtual Asset Exchange Request',
      priority: 'Critical',
      reason: 'A crypto wallet was identified as a possible payment or laundering destination.',
      ask: ['Exchange attribution and KYC, if hosted', 'Deposit / withdrawal trail and linked wallets', 'Time-bounded account access logs']
    });
  }
  if (hasType('discord_webhook')) {
    requests.push({
      title: 'Discord Preservation Request',
      priority: 'High',
      reason: 'Webhook or Discord delivery infrastructure was detected.',
      ask: ['Webhook creator and channel metadata', 'Associated guild / channel identifiers', 'Creation and update timestamps with IP logs']
    });
  }

  return requests;
}

async function hydrateBriefingWorkspace() {
  const output = document.getElementById('brief-output');
  const sourceSummary = document.getElementById('brief-source-summary');
  if (sourceSummary) {
    const context = await getBriefingContext();
    sourceSummary.textContent = context.summary;
  }
  if (output) {
    output.value = 'Building briefing...';
    try {
      output.value = await buildInvestigationBrief();
    } catch (err) {
      output.value = '';
      if (sourceSummary) {
        sourceSummary.textContent = err.message || 'Reasoning layer is not ready yet.';
      }
    }
  }
  await renderRequestPack();
  await renderEvidenceMatrix();
}

async function refreshBriefingSourceControls() {
  const mode = document.getElementById('brief-source-mode')?.value || 'active_analysis';
  const caseWrap = document.getElementById('brief-case-picker-wrap');
  const analysisWrap = document.getElementById('brief-analysis-picker-wrap');
  const showPickers = mode === 'selected_case';
  if (caseWrap) caseWrap.style.display = showPickers ? 'block' : 'none';
  if (analysisWrap) analysisWrap.style.display = showPickers ? 'block' : 'none';
  if (showPickers) {
    populateBriefingCaseSelector();
    await refreshBriefingAnalysisOptions();
  }
}

function populateBriefingCaseSelector() {
  const select = document.getElementById('brief-case-select');
  if (!select) return;
  const current = select.value;
  select.innerHTML = '<option value="">— Select a case —</option>' + allCases.map(c => `
    <option value="${c.id}">${escHtml(c.case_number)} — ${escHtml(c.title)}</option>
  `).join('');
  if (current) select.value = current;
}

async function refreshBriefingAnalysisOptions() {
  const caseId = document.getElementById('brief-case-select')?.value;
  const select = document.getElementById('brief-analysis-select');
  if (!select) return;
  if (!caseId) {
    select.innerHTML = '<option value="">Latest analysis in case</option>';
    return;
  }
  const caseData = await fetchBriefingCaseData(caseId);
  const analyses = caseData?.analyses || [];
  select.innerHTML = '<option value="">Latest analysis in case</option>' + analyses.map(a => `
    <option value="${a.id}">${escHtml(a.apk_filename)} (${a.threat_score}/100)</option>
  `).join('');
}

async function fetchBriefingCaseData(caseId) {
  if (!caseId) return null;
  if (briefingCaseCache[caseId]) return briefingCaseCache[caseId];
  const resp = await fetch(`/api/cases/${caseId}`);
  if (!resp.ok) return null;
  const data = await resp.json();
  briefingCaseCache[caseId] = data;
  return data;
}

async function fetchAnalysisById(analysisId) {
  if (!analysisId) return null;
  if (briefingAnalysisCache[analysisId]) return briefingAnalysisCache[analysisId];
  const resp = await fetch(`/api/analyses/${analysisId}`);
  if (!resp.ok) return null;
  const data = await resp.json();
  briefingAnalysisCache[analysisId] = data;
  return data;
}

async function getBriefingContext() {
  const mode = document.getElementById('brief-source-mode')?.value || 'active_analysis';
  if (mode === 'active_analysis') {
    return {
      analysis: normalizeBriefingAnalysis(currentResults),
      caseData: currentCaseData,
      summary: currentResults ? `Using active analysis: ${currentResults.file_info?.filename || 'sample'}` : 'No active analysis loaded.',
    };
  }
  if (mode === 'current_case') {
    const latest = normalizeBriefingAnalysis(await _latestAnalysisFromCase());
    return {
      analysis: latest,
      caseData: currentCaseData,
      summary: currentCaseData ? `Using open case: ${currentCaseData.case_number} — ${currentCaseData.title}` : 'No case is currently open.',
    };
  }
  const caseId = document.getElementById('brief-case-select')?.value || '';
  const analysisId = document.getElementById('brief-analysis-select')?.value || '';
  const caseData = await fetchBriefingCaseData(caseId);
  const analysis = normalizeBriefingAnalysis(analysisId ? await fetchAnalysisById(analysisId) : await _latestAnalysisFromCase(caseData));
  return {
    analysis,
    caseData,
    summary: caseData ? `Using selected case: ${caseData.case_number} — ${caseData.title}` : 'Select a case to build a briefing.',
  };
}

async function _latestAnalysisFromCase(caseDataArg = null) {
  const caseData = caseDataArg || currentCaseData;
  const analysisId = caseData?.analyses?.[0]?.id;
  if (!analysisId) return null;
  return await fetchAnalysisById(analysisId);
}

function normalizeBriefingAnalysis(data) {
  if (!data) return null;
  const clone = structuredClone ? structuredClone(data) : JSON.parse(JSON.stringify(data));
  clone.providers = clone.providers || inferProvidersFromAnalysis(clone);
  clone.lead_corroboration = clone.lead_corroboration || deriveLeadCorroboration(clone.iocs || []);
  clone.verdict = clone.verdict || deriveVerdictFromScore(clone.threat_score || 0);
  return clone;
}

function inferProvidersFromAnalysis(data) {
  const providers = [];
  const toolNames = (data.tool_results || []).map(t => t.name || '');
  if (toolNames.some(name => name.startsWith('virustotal'))) providers.push('VirusTotal');
  if (toolNames.some(name => name.startsWith('hybrid')) || data.hybrid_analysis) providers.push('Hybrid Analysis');
  providers.push('Local');
  return [...new Set(providers)];
}

function deriveLeadCorroboration(iocs) {
  return (iocs || []).map(ioc => ({
    type: ioc.type || 'unknown',
    label: ioc.label || ioc.type || 'Lead',
    value: ioc.value || '',
    sources: ioc.sources || [inferSourceFromIoc(ioc)],
    confidence: ioc.confidence || 'unknown',
    severity: ioc.severity || 'LOW',
    reason: ioc.evidence_reason || '',
  })).filter(item => item.value);
}

function inferSourceFromIoc(ioc) {
  const reason = String(ioc.evidence_reason || '');
  if (reason.includes('VirusTotal')) return 'VirusTotal';
  if (reason.includes('Hybrid')) return 'Hybrid Analysis';
  return 'Local';
}

function deriveVerdictFromScore(score) {
  const s = Number(score || 0);
  return {
    level: s >= 75 ? 'CRITICAL' : s >= 50 ? 'HIGH' : s >= 25 ? 'SUSPICIOUS' : 'LOW',
    score: s,
    reasons: [],
  };
}

function _recommendedActions(data) {
  const actions = [];
  const iocs = data?.iocs || [];
  if (iocs.some(i => i.type === 'telegram_token')) actions.push('Issue an immediate Telegram preservation request and capture bot metadata.');
  if (iocs.some(i => i.type === 'upi_address')) actions.push('Freeze or trace the linked UPI payment rail through the acquiring bank.');
  if (iocs.some(i => ['domain', 'ip_address', 'generic_url', 'ngrok_tunnel'].includes(i.type))) actions.push('Pivot the contacted infrastructure across registrar, hosting, and passive DNS sources.');
  if ((data?.hybrid_analysis?.network_connections || 0) > 0) actions.push('Preserve runtime communication evidence and correlate contacted hosts with case artifacts.');
  if (!actions.length) actions.push('Preserve the sample, hashes, and extracted artifacts; continue pivoting from any corroborated lead.');
  return actions.slice(0, 5);
}

/* ═══════════════════════════════════════════════════════════════════
   PHASE 2 — SANDBOX + CASE MANAGEMENT LOGIC
   ═══════════════════════════════════════════════════════════════════ */

// ── Officer Identity Modal & Init ───────────────────────────────────
function initOfficerIdentity() {
  const modal = document.getElementById('officer-modal');
  const btnConfirm = document.getElementById('btn-officer-confirm');
  const nameInput = document.getElementById('officer-name-input');
  const badgeInput = document.getElementById('badge-input');
  const pill = document.getElementById('officer-pill');
  const pillName = document.getElementById('officer-pill-name');
  const btnSwitch = document.getElementById('btn-switch-officer');

  // Load from localStorage
  const savedName = localStorage.getItem('officer_name');
  const savedBadge = localStorage.getItem('officer_badge');

  if (savedName && savedBadge) {
    currentOfficer.name = savedName;
    currentOfficer.badge = savedBadge;
    pillName.textContent = `${savedName} (${savedBadge})`;
    pill.style.display = 'flex';
    modal.style.display = 'none';
    initDashboard();
  } else {
    modal.style.display = 'flex';
  }

  btnConfirm.addEventListener('click', () => {
    const name = nameInput.value.trim();
    const badge = badgeInput.value.trim();
    if (!name || !badge) {
      alert('Officer Name and Badge Number are required to log into the Cyber Cell system.');
      return;
    }
    localStorage.setItem('officer_name', name);
    localStorage.setItem('officer_badge', badge);
    currentOfficer.name = name;
    currentOfficer.badge = badge;
    pillName.textContent = `${name} (${badge})`;
    pill.style.display = 'flex';
    modal.style.display = 'none';
    initDashboard();
  });

  btnSwitch.addEventListener('click', () => {
    localStorage.removeItem('officer_name');
    localStorage.removeItem('officer_badge');
    nameInput.value = currentOfficer.name;
    badgeInput.value = currentOfficer.badge;
    modal.style.display = 'flex';
  });
}

// ── Navigation & Dashboard Initialization ──────────────────────────
function initDashboard() {
  loadCases();
  setupNav();
  setupCaseCRUD();
  setupOSINT();
  setupBriefing();
  refreshBriefingSourceControls();

  // Set default active view to CASES page as the opening workspace
  const navAnalyze = document.getElementById('nav-analyze');
  const navBriefing = document.getElementById('nav-briefing');
  const navOsint = document.getElementById('nav-osint');
  const navCases = document.getElementById('nav-cases');
  const pageAnalyze = document.getElementById('page-analyze');
  const pageBriefing = document.getElementById('page-briefing');
  const pageOsint = document.getElementById('page-osint');
  const pageCases = document.getElementById('page-cases');

  navAnalyze.classList.remove('active');
  navBriefing.classList.remove('active');
  navOsint.classList.remove('active');
  navCases.classList.add('active');
  pageAnalyze.style.display = 'none';
  pageBriefing.style.display = 'none';
  pageOsint.style.display = 'none';
  pageCases.style.display = 'block';
}

function setupNav() {
  const navAnalyze = document.getElementById('nav-analyze');
  const navBriefing = document.getElementById('nav-briefing');
  const navOsint = document.getElementById('nav-osint');
  const navCases = document.getElementById('nav-cases');
  const pageAnalyze = document.getElementById('page-analyze');
  const pageBriefing = document.getElementById('page-briefing');
  const pageOsint = document.getElementById('page-osint');
  const pageCases = document.getElementById('page-cases');

  navAnalyze.addEventListener('click', () => {
    navAnalyze.classList.add('active');
    navBriefing.classList.remove('active');
    navOsint.classList.remove('active');
    navCases.classList.remove('active');
    pageAnalyze.style.display = 'block';
    pageBriefing.style.display = 'none';
    pageOsint.style.display = 'none';
    pageCases.style.display = 'none';
    // If returning from case detail, show list instead
    document.getElementById('cases-list-view').style.display = 'block';
    document.getElementById('case-detail-view').style.display = 'none';
    stopNotesPolling();
  });

  navBriefing.addEventListener('click', () => {
    navBriefing.classList.add('active');
    navAnalyze.classList.remove('active');
    navOsint.classList.remove('active');
    navCases.classList.remove('active');
    pageBriefing.style.display = 'block';
    pageAnalyze.style.display = 'none';
    pageOsint.style.display = 'none';
    pageCases.style.display = 'none';
    hydrateBriefingWorkspace();
    stopNotesPolling();
  });

  navOsint.addEventListener('click', () => {
    navOsint.classList.add('active');
    navAnalyze.classList.remove('active');
    navBriefing.classList.remove('active');
    navCases.classList.remove('active');
    pageOsint.style.display = 'block';
    pageAnalyze.style.display = 'none';
    pageBriefing.style.display = 'none';
    pageCases.style.display = 'none';
    loadCases();
    stopNotesPolling();
  });

  navCases.addEventListener('click', () => {
    navCases.classList.add('active');
    navAnalyze.classList.remove('active');
    navBriefing.classList.remove('active');
    navOsint.classList.remove('active');
    pageCases.style.display = 'block';
    pageAnalyze.style.display = 'none';
    pageBriefing.style.display = 'none';
    pageOsint.style.display = 'none';
    loadCases();
  });
}

// ── Case CRUD Operations ───────────────────────────────────────────
async function loadCases() {
  const seq = ++searchRequestSeq;
  const spinner = document.getElementById('cases-search-spinner');
  if (spinner && caseSearchQuery) {
    spinner.style.display = 'block';
  }
  try {
    let url = '/api/cases';
    if (caseSearchQuery) {
      url = `/api/cases/search?q=${encodeURIComponent(caseSearchQuery)}`;
    }
    const resp = await fetch(url);
    const data = await resp.json();
    
    if (seq !== searchRequestSeq) return;

    allCases = data.cases || [];
    renderCasesList();
    populateCaseSelectors();
    populateBriefingCaseSelector();
  } catch (err) {
    if (seq === searchRequestSeq) {
      console.error('Error loading cases:', err);
    }
  } finally {
    if (seq === searchRequestSeq && spinner) {
      spinner.style.display = 'none';
    }
  }
}

function renderCasesList() {
  const grid = document.getElementById('cases-grid');
  const empty = document.getElementById('cases-empty');

  // Filter cases locally by status
  const filtered = allCases.filter(c => {
    if (caseFilter === 'ALL') return true;
    return c.status === caseFilter;
  });

  if (filtered.length === 0) {
    grid.innerHTML = '';
    grid.appendChild(empty);
    empty.style.display = 'block';
    return;
  }
  empty.style.display = 'none';

  grid.innerHTML = filtered.map(c => {
    const dateStr = new Date(c.created_at).toLocaleDateString('en-IN', {
      day: '2-digit', month: 'short', year: 'numeric'
    });
    const tagsArr = c.tags ? c.tags.split(',').map(t => t.trim()).filter(Boolean) : [];
    
    return `
      <div class="case-card ${c.status}" onclick="viewCaseDetail('${c.id}')">
        <div class="case-card-header">
          <span class="case-card-number">${escHtml(c.case_number)}</span>
          <span class="case-card-status status-${c.status}">${escHtml(c.status)}</span>
        </div>
        <h3 class="case-card-title">${escHtml(c.title)}</h3>
        <p class="case-card-desc">${escHtml(c.description || 'No description provided.')}</p>
        <div class="case-card-meta">
          <span>🛡 ${escHtml(c.created_by)}</span>
          <span>📅 ${dateStr}</span>
          <span>🔬 ${c.analysis_count || 0} analyses</span>
        </div>
        ${tagsArr.length > 0 ? `
          <div class="case-card-tags">
            ${tagsArr.map(t => `<span class="case-tag">${escHtml(t)}</span>`).join('')}
          </div>
        ` : ''}
      </div>
    `;
  }).join('');
}

function populateCaseSelectors() {
  const s1 = document.getElementById('case-attach-select');
  const s2 = document.getElementById('attach-case-select-result');
  
  const options = allCases.map(c => `
    <option value="${c.id}">${escHtml(c.case_number)} — ${escHtml(c.title.substring(0, 40))}</option>
  `).join('');

  const fallback = '<option value="">— No case —</option>';
  const fallbackResult = '<option value="">— Select a case —</option>';

  if (s1) s1.innerHTML = fallback + options;
  if (s2) s2.innerHTML = fallbackResult + options;
}

function setupCaseCRUD() {
  const btnNew = document.getElementById('btn-new-case');
  const modal = document.getElementById('new-case-modal');
  const btnCancel = document.getElementById('btn-cancel-new-case');
  const btnSubmit = document.getElementById('btn-submit-new-case');
  const searchInput = document.getElementById('cases-search-input');
  const btnClearSearch = document.getElementById('btn-search-clear');

  btnNew.addEventListener('click', () => {
    modal.style.display = 'flex';
  });

  btnCancel.addEventListener('click', () => {
    modal.style.display = 'none';
  });

  btnSubmit.addEventListener('click', async () => {
    const title = document.getElementById('new-case-title').value.trim();
    const desc = document.getElementById('new-case-desc').value.trim();
    const tags = document.getElementById('new-case-tags').value.trim();

    if (!title) {
      alert('Case title is required.');
      return;
    }

    try {
      const resp = await fetch('/api/cases', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          title: title,
          description: desc,
          tags: tags,
          officer_name: currentOfficer.name,
          badge_number: currentOfficer.badge
        })
      });

      if (resp.ok) {
        modal.style.display = 'none';
        // Reset inputs
        document.getElementById('new-case-title').value = '';
        document.getElementById('new-case-desc').value = '';
        document.getElementById('new-case-tags').value = '';
        loadCases();
      } else {
        const err = await resp.json();
        alert('Failed to create case: ' + (err.error || 'Unknown error'));
      }
    } catch (err) {
      alert('Network error: ' + err.message);
    }
  });

  // Search input handlers
  searchInput.addEventListener('input', () => {
    caseSearchQuery = searchInput.value.trim();
    if (caseSearchQuery) {
      btnClearSearch.style.display = 'block';
    } else {
      btnClearSearch.style.display = 'none';
    }
    
    if (searchTimeout) {
      clearTimeout(searchTimeout);
    }
    
    // Immediate query if query is empty (cleared)
    if (!caseSearchQuery) {
      loadCases();
    } else {
      searchTimeout = setTimeout(() => {
        loadCases();
      }, 300);
    }
  });

  btnClearSearch.addEventListener('click', () => {
    searchInput.value = '';
    caseSearchQuery = '';
    btnClearSearch.style.display = 'none';
    loadCases();
  });

  // Local Filter Tabs
  document.querySelectorAll('.case-filter-btn').forEach(btn => {
    btn.addEventListener('click', (e) => {
      document.querySelectorAll('.case-filter-btn').forEach(b => b.classList.remove('active'));
      e.target.classList.add('active');
      caseFilter = e.target.dataset.status;
      renderCasesList();
    });
  });

  // Back button in detail view
  document.getElementById('btn-back-cases').addEventListener('click', () => {
    document.getElementById('cases-list-view').style.display = 'block';
    document.getElementById('case-detail-view').style.display = 'none';
    stopNotesPolling();
  });

  // Delete case in detail view
  const btnDeleteCase = document.getElementById('btn-delete-case');
  if (btnDeleteCase) {
    btnDeleteCase.addEventListener('click', async () => {
      if (!currentCaseId) return;
      if (!confirm('Are you sure you want to permanently delete this case? This action cannot be undone.')) {
        return;
      }
      try {
        const resp = await fetch(`/api/cases/${currentCaseId}`, {
          method: 'DELETE',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            officer_name: currentOfficer.name,
            badge_number: currentOfficer.badge
          })
        });
        const data = await resp.json();
        if (resp.ok) {
          document.getElementById('cases-list-view').style.display = 'block';
          document.getElementById('case-detail-view').style.display = 'none';
          stopNotesPolling();
          loadCases();
        } else {
          alert(data.error || 'Failed to delete case.');
        }
      } catch (err) {
        console.error(err);
        alert('Error communicating with server.');
      }
    });
  }

  // Attach result from Analyze page
  const btnAttachResult = document.getElementById('btn-attach-result');
  if (btnAttachResult) {
    btnAttachResult.addEventListener('click', async () => {
      const select = document.getElementById('attach-case-select-result');
      if (!select.value) {
        alert('Please select a case first.');
        return;
      }
      if (!currentResults) {
        alert('No analysis results to attach.');
        return;
      }

      try {
        const resp = await fetch(`/api/cases/${select.value}/attach`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            analysis: currentResults,
            officer_name: currentOfficer.name,
            badge_number: currentOfficer.badge
          })
        });

        if (resp.ok) {
          const successMsg = document.getElementById('attach-success-msg');
          if (successMsg) {
            successMsg.style.display = 'block';
            setTimeout(() => { successMsg.style.display = 'none'; }, 5000);
          }
          briefingCaseCache = {};
          loadCases();
        } else {
          const err = await resp.json();
          alert('Failed to attach analysis: ' + (err.error || 'Unknown error'));
        }
      } catch (err) {
        alert('Network error: ' + err.message);
      }
    });
  }
}

// ── Case Detail & Collaborative Note Editing ───────────────────────
async function viewCaseDetail(caseId) {
  currentCaseId = caseId;
  document.getElementById('cases-list-view').style.display = 'none';
  document.getElementById('case-detail-view').style.display = 'block';

  // Show "attach current analysis" if available
  const attachWrap = document.getElementById('attach-current-wrap');
  if (currentResults) {
    attachWrap.style.display = 'block';
  } else {
    attachWrap.style.display = 'none';
  }

  await fetchCaseDetails();
  startNotesPolling();
}

async function fetchCaseDetails() {
  if (!currentCaseId) return;

  try {
    const resp = await fetch(`/api/cases/${currentCaseId}`);
    if (!resp.ok) return;
    const c = await resp.json();
    currentCaseData = c;
    briefingCaseCache[currentCaseId] = c;
    if (document.getElementById('nav-briefing')?.classList.contains('active')) {
      hydrateBriefingWorkspace();
    }

    // Breadcrumb & Header
    document.getElementById('case-breadcrumb').textContent = `Cases / ${c.case_number}`;
    
    const dateStr = new Date(c.created_at).toLocaleDateString('en-IN', {
      day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit'
    });

    const header = document.getElementById('case-detail-header');
    header.innerHTML = `
      <h1 class="case-detail-title">${escHtml(c.title)}</h1>
      <div class="case-detail-meta">
        <span>🔢 Case Number: <strong>${escHtml(c.case_number)}</strong></span>
        <span>🛡 Opened by: <strong>${escHtml(c.created_by)} (${escHtml(c.badge_number)})</strong></span>
        <span>📅 Created: <strong>${dateStr}</strong></span>
      </div>
    `;

    // Collaborative Note updates (only update if not currently focused by editor)
    const editor = document.getElementById('notes-editor');
    if (!isEditorFocused) {
      editor.value = c.notes || '';
      updateCharCount(c.notes || '');
    }
    lastNotesVersion = c.notes_version;
    updateNotesMeta(c);

    // Status Panel buttons highlight
    document.querySelectorAll('.btn-status').forEach(btn => {
      if (btn.dataset.status === c.status) {
        btn.classList.add('current');
      } else {
        btn.classList.remove('current');
      }
    });

    // Analyses List
    renderCaseAnalyses(c.analyses || []);
    renderCaseOSINT(c.osint_reports || []);

    // Activity Log
    renderActivityLog(c.activity || []);

  } catch (err) {
    console.error('Error fetching case details:', err);
  }
}

function renderCaseOSINT(reports) {
  const list = document.getElementById('case-osint-list');
  const count = document.getElementById('osint-count');
  if (!list || !count) return;
  count.textContent = reports.length;
  if (reports.length === 0) {
    list.innerHTML = '<div class="case-analysis-item" style="color:var(--text-dim);cursor:default;">No OSINT reports attached.</div>';
    return;
  }
  list.innerHTML = reports.map(r => {
    const timeStr = new Date(r.timestamp).toLocaleString('en-IN', {
      day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit'
    });
    return `
      <div class="case-analysis-item" onclick="viewAttachedOSINT('${r.id}')">
        <div class="ca-filename">🔎 ${escHtml(r.title)}</div>
        <div class="ca-meta">Added by ${escHtml(r.created_by)} on ${timeStr}</div>
      </div>
    `;
  }).join('');
}

window.viewAttachedOSINT = async function(osintId) {
  try {
    const resp = await fetch(`/api/osint/${osintId}`);
    const data = await resp.json();
    if (!resp.ok || data.error) throw new Error(data.error || 'Failed to load OSINT');
    document.getElementById('nav-osint').click();
    currentOSINTReport = data;
    populateOSINTTextareaFromReport(data);
  } catch (err) {
    alert('Network error: ' + err.message);
  }
};

// ── Collaborative Notes Editor Sync ─────────────────────────────────
const notesEditor = document.getElementById('notes-editor');
const charCount = document.getElementById('notes-char-count');
const btnSaveNotes = document.getElementById('btn-save-notes');

notesEditor.addEventListener('focus', () => { isEditorFocused = true; });
notesEditor.addEventListener('blur', () => { isEditorFocused = false; });
notesEditor.addEventListener('input', () => {
  updateCharCount(notesEditor.value);
});

function updateCharCount(text) {
  charCount.textContent = `${text.length} chars`;
}

function updateNotesMeta(caseData) {
  const bar = document.getElementById('notes-meta-bar');
  const act = (caseData.activity || []).find(a => a.action === 'NOTES_UPDATED');
  
  if (act) {
    const timeStr = new Date(act.timestamp).toLocaleTimeString('en-IN', { hour12: false });
    bar.innerHTML = `Version <strong>v${caseData.notes_version}</strong> • Last edit by <strong>${escHtml(act.officer_name)}</strong> at ${timeStr}`;
  } else {
    bar.innerHTML = `Version <strong>v${caseData.notes_version}</strong> • No edits yet`;
  }
}

btnSaveNotes.addEventListener('click', async () => {
  if (!currentCaseId) return;

  btnSaveNotes.disabled = true;
  btnSaveNotes.classList.add('saving');
  btnSaveNotes.textContent = 'SAVING...';

  try {
    const resp = await fetch(`/api/cases/${currentCaseId}/notes`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        notes: notesEditor.value,
        officer_name: currentOfficer.name,
        badge_number: currentOfficer.badge
      })
    });

    if (resp.ok) {
      const data = await resp.json();
      lastNotesVersion = data.notes_version;
      const bar = document.getElementById('notes-meta-bar');
      const timeStr = new Date(data.updated_at).toLocaleTimeString('en-IN', { hour12: false });
      bar.innerHTML = `Version <strong>v${data.notes_version}</strong> • Last edit by <strong>${escHtml(data.updated_by)}</strong> at ${timeStr}`;
      
      // Flash indicator
      const syncBadge = document.getElementById('notes-sync-badge');
      const origText = syncBadge.textContent;
      syncBadge.textContent = '✓ SAVED';
      syncBadge.style.color = '#000';
      syncBadge.style.background = 'var(--green)';
      setTimeout(() => {
        syncBadge.textContent = origText;
        syncBadge.style.color = '';
        syncBadge.style.background = '';
      }, 1500);

      // Refresh activity log & metadata
      await fetchCaseDetails();
    } else {
      alert('Failed to save notes.');
    }
  } catch (err) {
    console.error('Error saving notes:', err);
  } finally {
    btnSaveNotes.disabled = false;
    btnSaveNotes.classList.remove('saving');
    btnSaveNotes.textContent = '💾 SAVE NOTES';
  }
});

// ── Real-Time Polling for Note Changes (Shared Notes collaboration) ──
function startNotesPolling() {
  stopNotesPolling();
  const syncLabel = document.getElementById('sync-label');
  const syncDot = document.querySelector('.sync-dot');

  notesPollInterval = setInterval(async () => {
    if (!currentCaseId) return;

    try {
      const resp = await fetch(`/api/cases/${currentCaseId}/version`);
      if (!resp.ok) return;
      const data = await resp.json();

      if (data.notes_version > lastNotesVersion) {
        // Shared changes detected! Fetch full details.
        // Alert sync visual indicator
        if (syncLabel) syncLabel.textContent = 'SYNCING...';
        if (syncDot) syncDot.style.background = 'var(--amber)';
        
        await fetchCaseDetails();
        
        if (syncLabel) syncLabel.textContent = 'LIVE SYNC';
        if (syncDot) syncDot.style.background = '';
      }
    } catch (err) {
      console.warn('Sync polling error:', err);
    }
  }, 4000); // Poll every 4 seconds
}

function stopNotesPolling() {
  if (notesPollInterval) {
    clearInterval(notesPollInterval);
    notesPollInterval = null;
  }
}

// ── Case Status Control ─────────────────────────────────────────────
document.querySelectorAll('.btn-status').forEach(btn => {
  btn.addEventListener('click', async () => {
    if (!currentCaseId) return;
    const targetStatus = btn.dataset.status;

    try {
      const resp = await fetch(`/api/cases/${currentCaseId}/status`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          status: targetStatus,
          officer_name: currentOfficer.name,
          badge_number: currentOfficer.badge
        })
      });

      if (resp.ok) {
        await fetchCaseDetails();
      } else {
        alert('Failed to change status.');
      }
    } catch (err) {
      console.error(err);
    }
  });
});

// ── Attach Current Analysis Button (within detail panel) ────────────
document.getElementById('btn-attach-current').addEventListener('click', async () => {
  if (!currentCaseId || !currentResults) return;

  try {
    const resp = await fetch(`/api/cases/${currentCaseId}/attach`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        analysis: currentResults,
        officer_name: currentOfficer.name,
        badge_number: currentOfficer.badge
      })
    });

    if (resp.ok) {
      document.getElementById('attach-current-wrap').style.display = 'none';
      await fetchCaseDetails();
    } else {
      const err = await resp.json();
      alert('Failed to attach analysis: ' + (err.error || 'Unknown error'));
    }
  } catch (err) {
    console.error(err);
  }
});

// ── Render Case Analyses ───────────────────────────────────────────
function renderCaseAnalyses(analyses) {
  const list = document.getElementById('case-analyses-list');
  const count = document.getElementById('analyses-count');

  count.textContent = analyses.length;
  if (analyses.length === 0) {
    list.innerHTML = '<div class="case-analysis-item" style="color:var(--text-dim);cursor:default;">No APK analyses attached to this case.</div>';
    return;
  }

  list.innerHTML = analyses.map(a => {
    const timeStr = new Date(a.timestamp).toLocaleString('en-IN', {
      day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit'
    });
    
    // threat score colors
    let scoreColor = 'var(--green)';
    if (a.threat_score >= 70) scoreColor = 'var(--red)';
    else if (a.threat_score >= 40) scoreColor = 'var(--amber)';

    return `
      <div class="case-analysis-item" onclick="viewAttachedAnalysis('${a.id}')">
        <div class="ca-filename">📦 ${escHtml(a.apk_filename)}</div>
        <div class="ca-score" style="color:${scoreColor}">Threat Score: ${a.threat_score}/100</div>
        <div class="ca-meta">Analysed by ${escHtml(a.analyzed_by)} on ${timeStr}</div>
      </div>
    `;
  }).join('');
}

async function viewAttachedAnalysis(analysisId) {
  try {
    const resp = await fetch(`/api/analyses/${analysisId}`);
    if (!resp.ok) {
      alert('Failed to load analysis.');
      return;
    }
    const data = await resp.json();

    // Swich view to Analyze page
    document.getElementById('nav-analyze').click();

    // Populate results
    currentResults = data;
    allIOCs = data.iocs || [];
    renderResults(data);
    const sourceMode = document.getElementById('brief-source-mode');
    if (sourceMode && sourceMode.value === 'active_analysis') {
      hydrateBriefingWorkspace();
    }

    // Hide console as we are viewing old results
    document.getElementById('console-section').style.display = 'none';

  } catch (err) {
    alert('Network error: ' + err.message);
  }
}

// ── Render Case Activity Log ───────────────────────────────────────
function renderActivityLog(activities) {
  const list = document.getElementById('activity-list');
  if (activities.length === 0) {
    list.innerHTML = '<div style="color:var(--text-dim);padding:8px 0;font-size:0.75rem">No activities logged yet.</div>';
    return;
  }

  list.innerHTML = activities.map(a => {
    const timeStr = new Date(a.timestamp).toLocaleString('en-IN', {
      day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit'
    });
    return `
      <div class="activity-item">
        <div class="activity-dot"></div>
        <div>
          <div class="activity-action">${escHtml(a.action)}</div>
          <div class="activity-detail">${escHtml(a.detail)}</div>
          <div class="activity-meta">by ${escHtml(a.officer_name)} (${escHtml(a.badge_number)}) • ${timeStr}</div>
        </div>
      </div>
    `;
  }).join('');
}

// ── Initialize when DOM ready ──────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  initOfficerIdentity();
});
