/* global browser */

function $(id) {
  return document.getElementById(id);
}

function formatBytes(n) {
  if (typeof n !== 'number' || Number.isNaN(n)) return '—';
  if (n < 1024) return `${n} B`;
  const kb = n / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  return `${(kb / 1024).toFixed(1)} MB`;
}

function escapeText(s) {
  return String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
}

function gradeClass(score) {
  if (score >= 85) return 'good';
  if (score >= 70) return 'warn';
  return 'bad';
}

async function getActiveTab() {
  const tabs = await browser.tabs.query({ active: true, currentWindow: true });
  return tabs[0];
}

function renderList(el, items, renderItem) {
  el.innerHTML = '';
  if (!items || !items.length) {
    const li = document.createElement('li');
    li.textContent = 'Nenhum.';
    el.appendChild(li);
    return;
  }
  for (const item of items) {
    const li = document.createElement('li');
    li.innerHTML = renderItem(item);
    el.appendChild(li);
  }
}

function renderTableBody(tbody, rowsHtml) {
  tbody.innerHTML = rowsHtml && rowsHtml.length ? rowsHtml.join('') : '<tr><td colspan="3" class="small">Nenhum.</td></tr>';
}

async function load() {
  const tab = await getActiveTab();
  if (!tab) return;

  const report = await browser.runtime.sendMessage({ type: 'privacyInspector:getReport', tabId: tab.id });

  $('pageUrl').textContent = report.pageUrl || tab.url || '—';

  const score = report.privacyScore?.score ?? 0;
  $('scoreValue').textContent = String(score);
  $('scoreValue').className = `scoreValue ${gradeClass(score)}`;
  $('scoreGrade').textContent = `Nota ${report.privacyScore?.grade || '—'}`;

  renderList($('scoreReasons'), report.privacyScore?.reasons || [], (r) => escapeText(r));

  // Third-party connections
  const third = (report.connections || []).filter((c) => c.thirdParty);
  $('thirdPartyMeta').textContent = `${report.thirdPartyDomains?.length || 0} domínios | ${third.length} requisições`;

  const thirdRows = third.slice(0, 200).map((c) => {
    const url = escapeText(c.url);
    const host = escapeText(c.host || '—');
    const type = escapeText(c.type || '—');
    return `<tr><td>${host}</td><td>${type}</td><td><div class="url">${url}</div></td></tr>`;
  });
  $('thirdPartyConnections').innerHTML = thirdRows.length ? thirdRows.join('') : '<tr><td colspan="3" class="small">Nenhum.</td></tr>';

  // Cookies
  const fpCookies = report.cookiesFirstParty || [];
  const tpCookies = report.cookiesThirdParty || [];
  const summarizeCookies = (arr) => {
    const session = arr.filter((c) => !c.inspected?.persistent).length;
    const persistent = arr.filter((c) => c.inspected?.persistent).length;
    return `${arr.length} total | ${session} sessão | ${persistent} persistentes`;
  };
  $('fpCookiesMeta').textContent = summarizeCookies(fpCookies);
  $('tpCookiesMeta').textContent = summarizeCookies(tpCookies);

  const cookieRow = (c) => {
    const kind = c.inspected?.persistent ? 'Persistente' : 'Sessão';
    return `<tr><td>${escapeText(c.name)}</td><td>${escapeText(c.inspected?.domain || c.domain || '—')}</td><td>${kind}</td></tr>`;
  };
  $('fpCookies').innerHTML = fpCookies.slice(0, 200).map(cookieRow).join('') || '<tr><td colspan="3" class="small">Nenhum.</td></tr>';
  $('tpCookies').innerHTML = tpCookies.slice(0, 200).map(cookieRow).join('') || '<tr><td colspan="3" class="small">Nenhum.</td></tr>';

  const supercookies = [];
  const etags = report.supercookies?.etags || [];
  if (etags.length) supercookies.push(`ETags observadas em respostas: ${etags.length} (pode permitir rastreio via cache).`);
  if (!supercookies.length) supercookies.push('Nenhum sinal detectado (heurísticas).');
  renderList($('supercookies'), supercookies, (t) => escapeText(t));

  // Storage
  const storage = report.storage || { localStorage: [], sessionStorage: [], indexedDB: [] };
  $('localStorage').innerHTML = (storage.localStorage || []).map((i) => `<tr><td>${escapeText(i.key)}</td><td>${formatBytes(i.bytes)}</td></tr>`).join('') || '<tr><td colspan="2" class="small">Nenhum.</td></tr>';
  $('sessionStorage').innerHTML = (storage.sessionStorage || []).map((i) => `<tr><td>${escapeText(i.key)}</td><td>${formatBytes(i.bytes)}</td></tr>`).join('') || '<tr><td colspan="2" class="small">Nenhum.</td></tr>';
  renderList($('indexedDB'), storage.indexedDB || [], (d) => escapeText(`${d.name}${d.version ? ` (v${d.version})` : ''}`));

  // Fingerprinting
  const fp = report.fingerprinting || { canvas: 0, webgl: 0, audio: 0, details: [] };
  $('fpMeta').textContent = `Canvas: ${fp.canvas} | WebGL: ${fp.webgl} | Audio: ${fp.audio}`;
  const fpRows = (fp.details || []).slice(-100).reverse().map((e) => {
    return `<tr><td>${escapeText(e.api)}</td><td>${escapeText(e.method)}</td><td>${escapeText(JSON.stringify(e.detail))}</td></tr>`;
  });
  $('fpDetails').innerHTML = fpRows.length ? fpRows.join('') : '<tr><td colspan="3" class="small">Nenhum.</td></tr>';

  // Cookie syncing
  const sync = report.cookieSyncFindings || [];
  $('syncMeta').textContent = `${sync.length} possíveis ocorrências (heurística por parâmetros)`;
  const syncRows = sync.slice(0, 100).map((s) => {
    const params = (s.params || []).map(([k, v]) => `${k}=${String(v).slice(0, 32)}`).join(', ');
    return `<tr><td>${escapeText(s.thirdPartyHost)}</td><td>${escapeText(params)}</td><td><div class="url">${escapeText(s.url)}</div></td></tr>`;
  });
  renderTableBody($('cookieSync'), syncRows);

  // Hijacking/hooking
  renderList($('suspiciousScripts'), report.suspicious?.externalScripts || [], (x) => escapeText(`${x.host || ''} — ${x.reason}: ${x.url}`));
  renderList($('suspiciousRedirects'), report.suspicious?.redirects || [], (x) => escapeText(`${x.reason}: ${x.from} → ${x.to}`));
}

$('refresh').addEventListener('click', () => load());
$('reset').addEventListener('click', async () => {
  const tab = await getActiveTab();
  if (!tab) return;
  await browser.runtime.sendMessage({ type: 'privacyInspector:reset', tabId: tab.id });
  await load();
});

load().catch((e) => {
  console.error(e);
});
