let currentScan = null;
let cachedHistory = [];
let activeFixTab = 'htaccess';

const tabButtons = document.querySelectorAll('.tab-btn');
const tabPanels = document.querySelectorAll('.tab-panel');
const scanForm = document.getElementById('scanForm');
const targetUrlInput = document.getElementById('targetUrl');
const crawlModeSelect = document.getElementById('crawlMode');
const authCheck = document.getElementById('authCheck');
const scanBtn = document.getElementById('scanBtn');
const fillDemoBtn = document.getElementById('fillDemoBtn');
const scanStatus = document.getElementById('scanStatus');
const scanError = document.getElementById('scanError');
const resultsSection = document.getElementById('resultsSection');
const severityFilter = document.getElementById('severityFilter');
const historySearch = document.getElementById('historySearch');
const historyList = document.getElementById('historyList');
const historyCount = document.getElementById('historyCount');
const fixTabButtons = document.querySelectorAll('.fix-tab');
const autofixCodeEl = document.querySelector('#autofixCode code');
const autofixBadgesEl = document.getElementById('autofixBadges');
const autofixSubtitleEl = document.getElementById('autofixSubtitle');
const copyFixBtn = document.getElementById('copyFixBtn');
const downloadFixBtn = document.getElementById('downloadFixBtn');

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function getBasePath() {
  const path = window.location.pathname;
  if (path.endsWith('/')) return path;
  const idx = path.lastIndexOf('/');
  return idx >= 0 ? path.slice(0, idx + 1) : '/';
}

const BASE = getBasePath();

function switchTab(tabName) {
  tabButtons.forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.tab === tabName);
  });
  tabPanels.forEach((panel) => {
    panel.classList.toggle('active', panel.id === `tab-${tabName}`);
  });
  if (tabName === 'history') {
    loadHistory();
  }
}

tabButtons.forEach((btn) => {
  btn.addEventListener('click', () => switchTab(btn.dataset.tab));
});

fillDemoBtn.addEventListener('click', () => {
  targetUrlInput.value = `${window.location.origin}${BASE}demo-target.php`;
  authCheck.checked = true;
});

function showError(msg) {
  scanError.textContent = msg;
  scanError.classList.remove('hidden');
}

function clearBanners() {
  scanStatus.classList.add('hidden');
  scanError.classList.add('hidden');
}

function renderFindings(findings, filterValue = 'ALL') {
  const list = document.getElementById('findingsList');
  const filtered = filterValue === 'ALL' ? findings : findings.filter((f) => f.severity === filterValue);

  if (filtered.length === 0) {
    list.innerHTML = '<div class="passed-item">No findings match this filter.</div>';
    return;
  }

  list.innerHTML = filtered
    .map(
      (f) => `
      <div class="finding-card">
        <div class="finding-top">
          <span class="sev-pill ${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
          <strong>${escapeHtml(f.title)}</strong>
          <span class="owasp-tag">${escapeHtml(f.owasp || f.category)}</span>
        </div>
        ${f.pageUrl ? `<div class="loc-badge">📍 Page: ${escapeHtml(f.pageUrl)}</div>` : ''}
        <p class="finding-desc">${escapeHtml(f.description)}</p>
        <div class="detail-box"><strong>Evidence:</strong> <code>${escapeHtml(f.evidence)}</code></div>
        <div class="detail-box fix"><strong>Remediation:</strong> ${escapeHtml(f.remediation)}</div>
      </div>`
    )
    .join('');
}

function renderScanResult(scan) {
  currentScan = scan;
  resultsSection.classList.remove('hidden');

  document.getElementById('resTargetUrl').textContent = scan.target.finalUrl;
  document.getElementById('resMeta').textContent = `Scanned: ${new Date(scan.scannedAt).toLocaleString()} | Pages: ${scan.pagesScanned || 1} | HTTP ${scan.target.httpStatus} | IP: ${scan.target.resolvedIp} | Duration: ${scan.durationMs} ms`;
  document.getElementById('resGrade').textContent = scan.stats.grade;
  document.getElementById('resScore').textContent = `${scan.stats.score}/100`;
  document.getElementById('resRisk').textContent = `${scan.stats.riskLevel} Risk`;

  const c = scan.stats.counts || {};
  document.getElementById('cntCritical').textContent = c.Critical || 0;
  document.getElementById('cntHigh').textContent = c.High || 0;
  document.getElementById('cntMedium').textContent = c.Medium || 0;
  document.getElementById('cntLow').textContent = c.Low || 0;
  document.getElementById('cntInfo').textContent = c.Info || 0;
  document.getElementById('cntPassed').textContent = c.Passed || 0;

  const tls = scan.tls || {};
  document.getElementById('tlsDetails').innerHTML = `
    <div class="kv-row"><span>HTTPS Enabled</span><strong>${tls.httpsEnabled ? 'Yes' : 'No'}</strong></div>
    <div class="kv-row"><span>Protocol</span><strong>${escapeHtml(tls.protocol || 'N/A')}</strong></div>
    <div class="kv-row"><span>Certificate Trusted</span><strong>${tls.authorized === null ? 'N/A' : tls.authorized ? 'Valid' : 'Untrusted'}</strong></div>
    <div class="kv-row"><span>Issuer</span><strong>${escapeHtml(tls.issuer || 'N/A')}</strong></div>
    <div class="kv-row"><span>Days Remaining</span><strong>${tls.daysRemaining !== null && tls.daysRemaining !== undefined ? `${tls.daysRemaining} days` : 'N/A'}</strong></div>
  `;

  const owaspEl = document.getElementById('owaspDetails');
  if (!scan.owaspBreakdown || scan.owaspBreakdown.length === 0) {
    owaspEl.innerHTML = '<div class="passed-item">No OWASP Top 10 misconfigurations flagged.</div>';
  } else {
    owaspEl.innerHTML = scan.owaspBreakdown
      .map((item) => `<div class="kv-row"><span>${escapeHtml(item.category)}</span><strong>${item.count} issue(s)</strong></div>`)
      .join('');
  }

  document.getElementById('findingsTotal').textContent = (scan.findings || []).length;
  severityFilter.value = 'ALL';
  renderFindings(scan.findings || [], 'ALL');
  renderAutoFix(scan.autofix);
  renderCrawledPages(scan.crawledPages || []);

  const passed = scan.passed || [];
  document.getElementById('passedTotal').textContent = passed.length;
  document.getElementById('passedList').innerHTML =
    passed.length === 0
      ? '<div class="detail-box">No passed checks recorded.</div>'
      : passed
          .map(
            (p) => `<div class="passed-item"><strong>✓ ${escapeHtml(p.title)}</strong><div><code>${escapeHtml(p.evidence)}</code></div></div>`
          )
          .join('');

  const hdrs = scan.responseHeaders || {};
  document.getElementById('headersTable').innerHTML = Object.entries(hdrs)
    .map(([k, v]) => `<div><strong>${escapeHtml(k)}:</strong> <code>${escapeHtml(v)}</code></div>`)
    .join('');
}

function renderCrawledPages(pages) {
  const totalEl = document.getElementById('pagesScannedTotal');
  const listEl = document.getElementById('crawledPagesList');
  if (!totalEl || !listEl) return;

  totalEl.textContent = pages.length || 1;
  if (!pages.length) {
    listEl.innerHTML = '<div class="detail-box">Single page scan completed.</div>';
    return;
  }

  listEl.innerHTML = pages
    .map(
      (p) => `
      <div class="page-row">
        <div>
          <strong>${escapeHtml(p.url)}</strong>
          <div class="meta-line">${escapeHtml(p.title || '')}</div>
        </div>
        <div class="page-badges">
          <span class="page-pill">HTTP ${escapeHtml(p.statusCode)}</span>
          <span class="page-pill ${p.issuesCount > 0 ? 'warn' : 'ok'}">${p.issuesCount || 0} issue(s)</span>
          ${p.outdatedLibs > 0 ? `<span class="page-pill warn">${p.outdatedLibs} outdated lib(s)</span>` : ''}
        </div>
      </div>`
    )
    .join('');
}

function renderAutoFix(autofix) {
  const pack = autofix || {
    hasFixes: false,
    coveredCount: 0,
    coveredItems: [],
    snippets: {
      htaccess: '# No server config fixes generated for this scan.',
      nginx: '# No server config fixes generated for this scan.',
      php: '<?php\n// No server config fixes generated for this scan.'
    }
  };

  autofixSubtitleEl.textContent = pack.hasFixes
    ? `Automatically generated remediation covering ${pack.coveredCount} detected configuration issue(s).`
    : 'All audited server headers and transport controls are already hardened!';

  autofixBadgesEl.innerHTML = (pack.coveredItems || [])
    .map((item) => `<span class="fix-chip">✓ ${escapeHtml(item)}</span>`)
    .join('');

  autofixCodeEl.textContent = (pack.snippets && pack.snippets[activeFixTab]) || '';
}

fixTabButtons.forEach((btn) => {
  btn.addEventListener('click', () => {
    activeFixTab = btn.dataset.fix;
    fixTabButtons.forEach((b) => b.classList.toggle('active', b.dataset.fix === activeFixTab));
    if (currentScan) {
      renderAutoFix(currentScan.autofix);
    }
  });
});

copyFixBtn.addEventListener('click', async () => {
  const text = autofixCodeEl.textContent || '';
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    const orig = copyFixBtn.textContent;
    copyFixBtn.textContent = '✓ Copied!';
    setTimeout(() => { copyFixBtn.textContent = orig; }, 1600);
  } catch {
    copyFixBtn.textContent = 'Copy Failed';
    setTimeout(() => { copyFixBtn.textContent = 'Copy Code'; }, 1600);
  }
});

downloadFixBtn.addEventListener('click', () => {
  const text = autofixCodeEl.textContent || '';
  if (!text) return;
  const filenames = {
    htaccess: 'dast-shield-htaccess.txt',
    nginx: 'dast-shield-nginx.conf',
    php: 'dast-shield-security-headers.php',
    libraries: 'dast-shield-library-upgrades.html'
  };
  const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filenames[activeFixTab] || 'dast-shield-fix.txt';
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
});

severityFilter.addEventListener('change', () => {
  if (currentScan) {
    renderFindings(currentScan.findings || [], severityFilter.value);
  }
});

scanForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  clearBanners();

  const url = targetUrlInput.value.trim();
  const authorized = authCheck.checked;
  const crawlSite = !crawlModeSelect || crawlModeSelect.value === 'crawl';

  scanBtn.disabled = true;
  scanBtn.textContent = 'Scanning...';
  scanStatus.textContent = crawlSite
    ? `Crawling website pages & running security + outdated library checks on ${url}...`
    : `Running non-destructive security checks on ${url}...`;
  scanStatus.classList.remove('hidden');

  try {
    const res = await fetch(`${BASE}api/scan.php`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url, authorized, crawlSite })
    });

    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || 'Scan failed.');
    }

    scanStatus.classList.add('hidden');
    renderScanResult(data);
    loadHistory();
  } catch (err) {
    scanStatus.classList.add('hidden');
    showError(err.message || 'Unable to complete security scan.');
  } finally {
    scanBtn.disabled = false;
    scanBtn.textContent = 'Start Security Scan';
  }
});

document.getElementById('exportHtmlBtn').addEventListener('click', () => {
  if (!currentScan) return;
  window.location.href = `${BASE}api/export.php?id=${encodeURIComponent(currentScan.id)}&format=html`;
});

document.getElementById('exportJsonBtn').addEventListener('click', () => {
  if (!currentScan) return;
  window.location.href = `${BASE}api/export.php?id=${encodeURIComponent(currentScan.id)}&format=json`;
});

document.getElementById('printPdfBtn').addEventListener('click', () => {
  window.print();
});

function renderHistory(items) {
  historyCount.textContent = cachedHistory.length;
  if (!items || items.length === 0) {
    historyList.innerHTML = '<div class="detail-box">No scans saved yet. Run your first security assessment from the New Scan tab.</div>';
    return;
  }

  historyList.innerHTML = items
    .map(
      (item) => `
      <div class="history-item">
        <div>
          <strong>${escapeHtml(item.finalUrl)}</strong>
          <div class="meta-line">
            ${new Date(item.scannedAt).toLocaleString()} &bull; Score: <strong>${item.score}/100 (${escapeHtml(item.grade)})</strong> &bull;
            Critical: ${item.counts?.Critical || 0}, High: ${item.counts?.High || 0}, Medium: ${item.counts?.Medium || 0}
          </div>
        </div>
        <div class="history-actions">
          <button type="button" class="btn-secondary" data-action="view" data-id="${escapeHtml(item.id)}">View Report</button>
          <button type="button" class="btn-danger" data-action="delete" data-id="${escapeHtml(item.id)}">Delete</button>
        </div>
      </div>`
    )
    .join('');
}

async function loadHistory() {
  try {
    const res = await fetch(`${BASE}api/scans.php`);
    cachedHistory = await res.json();
    const q = historySearch.value.trim().toLowerCase();
    const filtered = q
      ? cachedHistory.filter((s) => (s.finalUrl || '').toLowerCase().includes(q) || (s.hostname || '').toLowerCase().includes(q))
      : cachedHistory;
    renderHistory(filtered);
  } catch {
    historyList.innerHTML = '<div class="error-banner">Failed to load scan history.</div>';
  }
}

historySearch.addEventListener('input', () => {
  const q = historySearch.value.trim().toLowerCase();
  const filtered = q
    ? cachedHistory.filter((s) => (s.finalUrl || '').toLowerCase().includes(q) || (s.hostname || '').toLowerCase().includes(q))
    : cachedHistory;
  renderHistory(filtered);
});

historyList.addEventListener('click', async (e) => {
  const btn = e.target.closest('button[data-action]');
  if (!btn) return;
  const { action, id } = btn.dataset;

  if (action === 'view') {
    const res = await fetch(`${BASE}api/scans.php?id=${encodeURIComponent(id)}`);
    if (res.ok) {
      const fullScan = await res.json();
      renderScanResult(fullScan);
      switchTab('scanner');
      window.scrollTo({ top: 0, behavior: 'smooth' });
    }
  } else if (action === 'delete') {
    const res = await fetch(`${BASE}api/scans.php?id=${encodeURIComponent(id)}&action=delete`, { method: 'POST' });
    if (res.ok) {
      loadHistory();
    }
  }
});

loadHistory();
