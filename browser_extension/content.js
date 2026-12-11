// RiskWise Content Script — Real-time click interception
(() => {
  document.addEventListener(
    'click',
    (event) => {
      const target = event.target instanceof Element ? event.target.closest('a[href]') : null;
      if (!target) return;

      const rawHref = target.getAttribute('href') || '';
      if (
        !rawHref ||
        rawHref.startsWith('#') ||
        rawHref.startsWith('mailto:') ||
        rawHref.startsWith('tel:')
      ) {
        return;
      }

      const resolvedUrl = target.href;
      if (!resolvedUrl || resolvedUrl.startsWith('chrome-extension://')) {
        return;
      }

      const anchorText = (target.textContent || '').trim().slice(0, 200);
      const sourcePageUrl = window.location.href;

      // Send link click telemetry to background service worker for real-time scan
      chrome.runtime.sendMessage(
        {
          type: 'SCAN_CLICKED_URL',
          url: resolvedUrl,
          source_page_url: sourcePageUrl,
          anchor_text: anchorText,
        },
        (response) => {
          if (chrome.runtime.lastError) return;
          if (response && response.should_block) {
            // Navigation will be redirected to blocked.html by background service worker
            event.preventDefault();
            event.stopPropagation();
          }
        },
      );
    },
    true,
  );
})();
