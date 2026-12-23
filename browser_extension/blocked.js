document.addEventListener('DOMContentLoaded', () => {
  const params = new URLSearchParams(window.location.search);
  const url = params.get('url') || '';
  const domain = params.get('domain') || '';
  const verdict = params.get('verdict') || 'MALICIOUS';
  const score = params.get('score') || '90';
  const threat = params.get('threat') || 'Security Threat';
  const reason = params.get('reason') || 'Matched known threat indicator.';
  const recordId = params.get('recordId') || '';

  document.getElementById('threatKicker').textContent = `${verdict} · ${threat} · Risk ${score}/100`;
  document.getElementById('blockedUrl').textContent = url;
  document.getElementById('reasonText').textContent = reason;
  document.getElementById('metaSummary').textContent = `Target host: ${domain} · Navigation redirected after scanning; the target may have started loading`;

  document.getElementById('backBtn').addEventListener('click', () => {
    if (window.history.length > 1) {
      window.history.back();
    } else {
      window.close();
    }
  });

  document.getElementById('overrideBtn').addEventListener('click', () => {
    chrome.runtime.sendMessage(
      { type: 'ALLOW_ONCE_OVERRIDE', url, recordId },
      () => {
        window.location.href = url;
      },
    );
  });
});
