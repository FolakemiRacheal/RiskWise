document.addEventListener('DOMContentLoaded', async () => {
  const toggleBtn = document.getElementById('toggleBtn');
  const apiUrlInput = document.getElementById('apiUrlInput');
  const saveConfigBtn = document.getElementById('saveConfigBtn');
  const logsContainer = document.getElementById('logsContainer');

  const data = await chrome.storage.local.get({
    apiBaseUrl: 'http://127.0.0.1:8000',
    protectionEnabled: true,
    recentLogs: [],
  });

  apiUrlInput.value = data.apiBaseUrl;
  renderToggle(data.protectionEnabled);
  renderLogs(data.recentLogs);

  function renderToggle(enabled) {
    toggleBtn.textContent = enabled ? 'Protection On' : 'Protection Paused';
    toggleBtn.classList.toggle('active', enabled);
  }

  function renderLogs(logs) {
    if (!logs || logs.length === 0) {
      logsContainer.innerHTML = '<div class="log-item">No clicks recorded yet.</div>';
      return;
    }
    logsContainer.innerHTML = '';
    for (const item of logs.slice(0, 12)) {
      const row = document.createElement('div');
      row.className = 'log-item';
      const cls =
        item.verdict === 'MALICIOUS'
          ? 'verdict-malicious'
          : item.verdict === 'SUSPICIOUS'
            ? 'verdict-suspicious'
            : 'verdict-safe';
      row.innerHTML = `
        <div class="log-domain">${escapeHtml(item.domain)}</div>
        <div class="log-meta">
          <span class="${cls}">${escapeHtml(item.verdict)}</span>
          · Score ${Number(item.risk_score)}/100 · ${escapeHtml(item.action_taken)}
        </div>
      `;
      logsContainer.appendChild(row);
    }
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  toggleBtn.addEventListener('click', async () => {
    const current = await chrome.storage.local.get({ protectionEnabled: true });
    const next = !current.protectionEnabled;
    await chrome.storage.local.set({ protectionEnabled: next });
    renderToggle(next);
  });

  saveConfigBtn.addEventListener('click', async () => {
    const url = apiUrlInput.value.trim() || 'http://127.0.0.1:8000';
    await chrome.storage.local.set({ apiBaseUrl: url });
    saveConfigBtn.textContent = 'Saved';
    setTimeout(() => {
      saveConfigBtn.textContent = 'Save Endpoint';
    }, 1200);
  });
});
