const API_BASE = 'http://localhost:8000';

const loadingMessages = [
  'Extracting page features...',
  'Analysing URL structure...',
  'Checking domain signals...',
  'Running AI threat analysis...',
  'Generating verdict...'
];

let loadingInterval;

function cycleMsgs(el) {
  let i = 0;
  el.textContent = loadingMessages[i];
  loadingInterval = setInterval(() => {
    i = (i + 1) % loadingMessages.length;
    el.textContent = loadingMessages[i];
  }, 900);
}

function stopCycle() {
  clearInterval(loadingInterval);
}

function renderResult(data) {
  // Hide idle + loading, show result
  document.getElementById('idleState').style.display  = 'none';
  document.getElementById('scanBtn').style.display    = 'none';
  document.getElementById('loading').style.display    = 'none';
  document.getElementById('errorMsg').style.display   = 'none';
  document.getElementById('result').style.display     = 'block';
  document.getElementById('footer').style.display     = 'flex';

  const level = data.threat_level; // 'safe' | 'warning' | 'danger'

  const card    = document.getElementById('verdictCard');
  const label   = document.getElementById('verdictLabel');
  const icon    = document.getElementById('verdictIcon');
  const text    = document.getElementById('verdictText');
  const pill    = document.getElementById('scorePill');
  const summary = document.getElementById('verdictSummary');
  const signals = document.getElementById('signalsList');
  const meta    = document.getElementById('metaRow');

  card.className  = `verdict-card ${level}`;
  label.className = `verdict-label ${level}`;

  const icons = {
    safe:    '<circle cx="12" cy="12" r="10"/><path d="M9 12l2 2 4-4"/>',
    warning: '<path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>',
    danger:  '<circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/>'
  };

  const labels = { safe: 'Safe', warning: 'Suspicious', danger: 'Dangerous' };

  icon.innerHTML    = icons[level] || icons.warning;
  text.textContent  = labels[level] || 'Unknown';
  pill.textContent  = `${data.risk_score}/100`;
  summary.textContent = data.summary;

  // Signals
  signals.innerHTML = '';
  (data.signals || []).forEach(sig => {
    const cls = sig.severity === 'high' ? 'red' : sig.severity === 'medium' ? 'amber' : 'green';
    const dot = cls === 'red'
      ? '<path d="M18 6 6 18M6 6l12 12"/>'
      : cls === 'amber'
        ? '<circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>'
        : '<polyline points="20 6 9 17 4 12"/>';
    const div = document.createElement('div');
    div.className = `signal ${cls}`;
    div.innerHTML = `
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">${dot}</svg>
      <span>${sig.message}</span>`;
    signals.appendChild(div);
  });

  // Meta chips
  meta.innerHTML = '';
  if (data.domain_age_days !== null && data.domain_age_days !== undefined) {
    const age = data.domain_age_days < 30
      ? `<span style="color:var(--danger)">${data.domain_age_days}d old</span>`
      : `${(data.domain_age_days / 365).toFixed(1)}yr old`;
    meta.innerHTML += `<div class="meta-chip">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="18" rx="2"/><line x1="3" y1="10" x2="21" y2="10"/></svg>
      Domain: ${age}
    </div>`;
  }
  meta.innerHTML += `<div class="meta-chip">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0110 0v4"/></svg>
    SSL: ${data.has_ssl ? '✓' : '✗'}
  </div>`;

  document.getElementById('scanTime').textContent =
    `Scanned at ${new Date().toLocaleTimeString()}`;
}

async function doScan(tab) {
  // Reset UI
  document.getElementById('idleState').style.display  = 'none';
  document.getElementById('scanBtn').style.display    = 'none';
  document.getElementById('result').style.display     = 'none';
  document.getElementById('footer').style.display     = 'none';
  document.getElementById('errorMsg').style.display   = 'none';
  document.getElementById('loading').style.display    = 'flex';

  cycleMsgs(document.getElementById('loadingMsg'));

  try {
    let pageText = '', pageTitle = '', links = [];

    try {
      const [res] = await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        func: () => ({
          text:  document.body.innerText.slice(0, 4000),
          title: document.title,
          links: Array.from(document.querySelectorAll('a[href]'))
                      .map(a => a.href)
                      .filter(h => h.startsWith('http'))
                      .slice(0, 30)
        })
      });
      pageText  = res.result.text  || '';
      pageTitle = res.result.title || '';
      links     = res.result.links || [];
    } catch (e) {
      // restricted page — continue with URL only
    }

    const response = await fetch(`${API_BASE}/analyse`, {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: tab.url, page_text: pageText, page_title: pageTitle, links })
    });

    if (!response.ok) throw new Error(`Server error: ${response.status}`);

    const data = await response.json();

    stopCycle();
    renderResult(data);

  } catch (err) {
    stopCycle();
    document.getElementById('loading').style.display  = 'none';
    document.getElementById('errorMsg').style.display = 'block';
    document.getElementById('errorMsg').textContent   = err.message.includes('fetch')
      ? 'Cannot reach the ShieldScan backend. Make sure the Python server is running on port 8000.'
      : `Error: ${err.message}`;
    document.getElementById('scanBtn').style.display  = 'block';
    document.getElementById('idleState').style.display = 'block';
  }
}

document.addEventListener('DOMContentLoaded', async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });

  document.getElementById('currentUrl').textContent = tab.url || 'Unknown';

  document.getElementById('scanBtn').addEventListener('click',   () => doScan(tab));
  document.getElementById('rescanBtn').addEventListener('click', () => doScan(tab));
});