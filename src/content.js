
(function () {
  const s = document.createElement('script');
  s.src = browser.runtime.getURL('src/injected.js');
  s.async = false;
  (document.documentElement || document.head || document.body).appendChild(s);
  s.onload = () => s.remove();

  window.addEventListener('message', (event) => {
    if (event.source !== window) return;
    const data = event.data;
    if (!data || data.__privacyInspector !== true) return;

    if (data.type === 'fingerprint') {
      browser.runtime.sendMessage({
        type: 'privacyInspector:fingerprintEvent',
        api: data.api,
        method: data.method,
        detail: data.detail
      }).catch(() => {});
    }

    if (data.type === 'storageSnapshot') {
      browser.runtime.sendMessage({
        type: 'privacyInspector:storageSnapshot',
        storage: data.storage
      }).catch(() => {});
    }
  });
})();
