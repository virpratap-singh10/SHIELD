/* ═══════════════════════════════════════════════════════════════════
   app.js — APK Forensics Intel Dashboard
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
  if (!file.name.endsWith('.apk')) {
    consoleLog('ERROR: Only .apk files are accepted.', 'log-error');
    return;
  }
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

  await consoleLog('━━━━ APK FORENSICS INTEL SYSTEM — ANALYSIS START ━━━━', 'log-section');
  await consoleLog(`Target: ${file.name} (${(file.size/1048576).toFixed(2)} MB)`, 'log-info', 80);
  await consoleLog('Uploading APK to analysis backend...', 'log-info', 200);

  const formData = new FormData();
  formData.append('apk', file);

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
    await consoleLog('Running multi-stage analysis pipeline...', 'log-info', 300);
    await consoleLog('  Stage 0: Pre-validation (zip-bomb detection, structure checks)...', 'log-info', 200);
    await consoleLog('  Stage A: Androguard full decompilation engine (30s budget)...', 'log-info', 300);
    await consoleLog('  Stage B: apkInspector fallback + raw string extraction (45s budget)...', 'log-info', 200);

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
      btnAnalyze.innerHTML = '<span class="btn-text">⚡ ANALYZE APK</span>';
      return;
    }

    // Pipeline stages
    const stages = data.analysis_stages || [];
    if (stages.includes('androguard_full')) {
      await consoleLog('✓ Stage A: Androguard full parse — SUCCESS', 'log-success', 100);
    } else {
      if (stages.includes('androguard_failed')) {
        await consoleLog('⚠ Stage A: Androguard parser — FAILED/TIMED OUT (falling back)', 'log-warn', 100);
      }
      if (stages.includes('fallback_raw')) {
        await consoleLog('✓ Stage B: Fallback raw extractor — ACTIVE', 'log-success', 100);
      }
    }

    await consoleLog(`✓ Package: ${data.metadata?.package || 'N/A'}`, 'log-success', 100);
    await consoleLog(`✓ App Name: ${data.metadata?.app_name || 'N/A'}`, 'log-success', 80);
    await consoleLog(`✓ Extracted ${data.string_count || 0} strings | ${data.class_count || 0} classes`, 'log-info', 100);

    // DEX / Native info
    const dexCount = data.dex_info?.total_count || 0;
    const libCount = (data.native_libs || []).length;
    if (dexCount > 0) await consoleLog(`  → ${dexCount} DEX file(s) ${data.dex_info?.multidex ? '(MULTI-DEX)' : ''}`, 'log-info', 80);
    if (libCount > 0) await consoleLog(`  → ${libCount} native .so library(ies) bundled`, 'log-info', 80);

    // Assets
    const suspAssets = (data.asset_inventory?.suspicious_files || []).length;
    if (suspAssets > 0) await consoleLog(`⚠ ${suspAssets} suspicious payload(s) in assets/`, 'log-warn', 100);

    await consoleLog('Running IOC pattern scanner (19 pattern types)...', 'log-info', 200);
    await consoleLog(`  → Telegram, Firebase, Discord, Ngrok, UPI, crypto, GitHub, Pastebin...`, 'log-info', 150);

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
    btnAnalyze.innerHTML = '<span class="btn-text">⚡ ANALYZE APK</span>';
    return;
  }

  consoleBadge.className = 'section-badge done';
  consoleBadge.textContent = 'COMPLETE';
  btnAnalyze.disabled = false;
  btnAnalyze.innerHTML = '<span class="btn-text">⚡ ANALYZE APK</span>';

  currentResults = data;
  allIOCs = data.iocs || [];
  renderResults(data);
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
  renderThreatIndicators(data.threat_indicators || []);
  renderPermissions(data.dangerous_permissions || []);
  renderIOCs(allIOCs);
  renderNetworkFlows(data.network_flows || []);
  renderTelegramSection(data.telegram_tokens_found || []);
  renderComponents(data.components || {});
  renderIntentFilters(data.intent_filters || []);
  renderDexInfo(data.dex_info || {});
  renderNativeLibs(data.native_libs || []);
  renderAssetInventory(data.asset_inventory || {});
  renderCertInfo(data.cert_info || {}, data.metadata?.certificate || null);
  renderPipelineStatus(data.analysis_stages || [], data.sandbox_info || '');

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

  const fields = [
    ['Package',      meta.package || 'N/A'],
    ['App Name',     meta.app_name || 'N/A'],
    ['Version',      `${meta.version_name || '?'} (${meta.version_code || '?'})`],
    ['Min SDK',      meta.min_sdk || 'N/A'],
    ['Target SDK',   meta.target_sdk || 'N/A'],
    ['File Size',    fi.size_human || 'N/A'],
    ['Strings',      data.string_count?.toLocaleString() || '0'],
    ['Classes',      data.class_count?.toLocaleString() || '0'],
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
    return `
    <div class="ioc-item ${ioc.severity}" data-ioc-idx="${idx}">
      <div class="ioc-sev">${ioc.severity}</div>
      <div class="ioc-body">
        <div class="ioc-label">${escHtml(ioc.label)}</div>
        <div class="ioc-value">${escHtml(ioc.value)}</div>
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
function renderCertInfo(certZip, certAndroguard) {
  const section = document.getElementById('cert-info-section');
  const grid = document.getElementById('cert-info-grid');

  const hasZip = certZip && (certZip.cert_files || certZip.entries_signed);
  const hasAg = certAndroguard && (certAndroguard.serial || certAndroguard.issuer);

  if (!hasZip && !hasAg) { section.style.display = 'none'; return; }

  section.style.display = 'block';
  let html = '<div class="cert-grid-inner">';

  if (hasAg) {
    html += `
      <div class="cert-item"><span class="cert-label">Serial</span><span class="cert-value">${escHtml(certAndroguard.serial || 'N/A')}</span></div>
      <div class="cert-item"><span class="cert-label">Issuer</span><span class="cert-value">${escHtml(certAndroguard.issuer || 'N/A')}</span></div>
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
function renderPipelineStatus(stages, sandboxInfo) {
  const section = document.getElementById('pipeline-status-section');
  const grid = document.getElementById('pipeline-status-grid');

  section.style.display = 'block';

  const allStages = [
    { key: 'androguard_full', label: 'Androguard Full Parse', icon: '🔬' },
    { key: 'androguard_failed', label: 'Androguard (Failed/Timeout)', icon: '⚠' },
    { key: 'fallback_raw', label: 'Fallback Raw Extractor', icon: '🔧' },
  ];

  grid.innerHTML = `
    <div class="pipeline-info">${escHtml(sandboxInfo)}</div>
    <div class="pipeline-stages">
      ${allStages.map(s => {
        const active = stages.includes(s.key);
        const isFail = s.key === 'androguard_failed';
        let cls = 'pipeline-stage';
        if (active && isFail) cls += ' stage-warn';
        else if (active) cls += ' stage-ok';
        else cls += ' stage-skip';
        return `<div class="${cls}"><span>${s.icon}</span><span>${escHtml(s.label)}</span><span class="stage-status">${active ? (isFail ? 'FAILED' : '✓ RAN') : '— SKIPPED'}</span></div>`;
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

  // Set default active view to CASES page as the opening workspace
  const navAnalyze = document.getElementById('nav-analyze');
  const navCases = document.getElementById('nav-cases');
  const pageAnalyze = document.getElementById('page-analyze');
  const pageCases = document.getElementById('page-cases');

  navAnalyze.classList.remove('active');
  navCases.classList.add('active');
  pageAnalyze.style.display = 'none';
  pageCases.style.display = 'block';
}

function setupNav() {
  const navAnalyze = document.getElementById('nav-analyze');
  const navCases = document.getElementById('nav-cases');
  const pageAnalyze = document.getElementById('page-analyze');
  const pageCases = document.getElementById('page-cases');

  navAnalyze.addEventListener('click', () => {
    navAnalyze.classList.add('active');
    navCases.classList.remove('active');
    pageAnalyze.style.display = 'block';
    pageCases.style.display = 'none';
    // If returning from case detail, show list instead
    document.getElementById('cases-list-view').style.display = 'block';
    document.getElementById('case-detail-view').style.display = 'none';
    stopNotesPolling();
  });

  navCases.addEventListener('click', () => {
    navCases.classList.add('active');
    navAnalyze.classList.remove('active');
    pageCases.style.display = 'block';
    pageAnalyze.style.display = 'none';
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

    // Activity Log
    renderActivityLog(c.activity || []);

  } catch (err) {
    console.error('Error fetching case details:', err);
  }
}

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
