/* global browser */

const stateByTab = new Map();

function getOrInitTabState(tabId) {
  if (!stateByTab.has(tabId)) {
    stateByTab.set(tabId, {
      createdAt: Date.now(),
      pageUrl: null,
      pageHost: null,
      connections: [], 
      thirdPartyDomains: new Set(),
      cookiesFirstParty: [],
      cookiesThirdParty: [],
      cookieSyncFindings: [],
      supercookies: { etags: [], hstsLike: [] },
      redirects: [], 
      suspicious: { externalScripts: [], redirects: [], hookIndicators: [] },
      fingerprinting: { canvas: 0, webgl: 0, audio: 0, details: [] },
      storage: { localStorage: [], sessionStorage: [], indexedDB: [] },
      privacyScore: { score: 100, grade: "A", reasons: [] }
    });
  }
  return stateByTab.get(tabId);
}

function hostFromUrl(url) {
  try {
    return new URL(url).hostname;
  } catch {
    return null;
  }
}

function isThirdParty(requestUrl, pageUrl) {
  try {
    const r = new URL(requestUrl);
    const p = new URL(pageUrl);
    return r.hostname !== p.hostname;
  } catch {
    return false;
  }
}

function isProbablySuspiciousScript(url) {
  return (
    /\/\/[^/]*(?:\.ru|\.cn)\b/i.test(url) ||
    /\/\/[^/]*(?:track|ads|adservice|metrics|analytics|pixel)\b/i.test(url) ||
    /\bmin\.js\b/i.test(url) && /\b(crypt|miner)\b/i.test(url) ||
    /\beval\b/i.test(url)
  );
}

function computePrivacyScore(tabState) {
  let score = 100;
  const reasons = [];

  const thirdPartyDomainCount = tabState.thirdPartyDomains.size;
  if (thirdPartyDomainCount > 0) {
    const penalty = Math.min(30, thirdPartyDomainCount * 2);
    score -= penalty;
    reasons.push(`Conexões com ${thirdPartyDomainCount} domínios de terceira parte (-${penalty}).`);
  }

  const tpCookies = tabState.cookiesThirdParty.length;
  if (tpCookies > 0) {
    const penalty = Math.min(25, tpCookies * 2);
    score -= penalty;
    reasons.push(`Cookies de terceira parte detectados: ${tpCookies} (-${penalty}).`);
  }

  const fpCalls = tabState.fingerprinting.canvas + tabState.fingerprinting.webgl + tabState.fingerprinting.audio;
  if (fpCalls > 0) {
    const penalty = Math.min(30, fpCalls * 3);
    score -= penalty;
    reasons.push(`Sinais de fingerprinting (Canvas/WebGL/Audio): ${fpCalls} chamadas (-${penalty}).`);
  }

  const storageItems = tabState.storage.localStorage.length + tabState.storage.sessionStorage.length + tabState.storage.indexedDB.length;
  if (storageItems > 0) {
    const penalty = Math.min(10, storageItems);
    score -= penalty;
    reasons.push(`Persistência no cliente (Storage/IndexedDB): ${storageItems} itens (-${penalty}).`);
  }

  const redirects = tabState.redirects.length;
  if (redirects > 0) {
    const penalty = Math.min(10, redirects * 2);
    score -= penalty;
    reasons.push(`Redirecionamentos observados: ${redirects} (-${penalty}).`);
  }

  const suspicious = tabState.suspicious.externalScripts.length + tabState.suspicious.redirects.length;
  if (suspicious > 0) {
    const penalty = Math.min(20, suspicious * 5);
    score -= penalty;
    reasons.push(`Sinais suspeitos (scripts/redirects): ${suspicious} (-${penalty}).`);
  }

  score = Math.max(0, Math.min(100, Math.round(score)));
  let grade = "A";
  if (score < 85) grade = "B";
  if (score < 70) grade = "C";
  if (score < 50) grade = "D";
  if (score < 30) grade = "F";

  tabState.privacyScore = { score, grade, reasons };
}

function classifyCookie(cookie, pageHost) {
  const domain = (cookie.domain || "").replace(/^\./, "");
  const firstParty = domain === pageHost || domain.endsWith(`.${pageHost}`);
  const persistent = typeof cookie.expirationDate === "number";
  return {
    ...cookie,
    inspected: {
      firstParty,
      persistent,
      domain
    }
  };
}

async function refreshCookiesForTab(tabId) {
  const tab = await browser.tabs.get(tabId);
  const tabState = getOrInitTabState(tabId);
  tabState.pageUrl = tab.url;
  tabState.pageHost = hostFromUrl(tab.url);
  if (!tabState.pageHost) return;

  tabState.cookiesFirstParty = [];
  tabState.cookiesThirdParty = [];

  const allCookies = await browser.cookies.getAll({});
  for (const c of allCookies) {
    const inspected = classifyCookie(c, tabState.pageHost);
  
    const domain = inspected.inspected.domain;
    const appliesToPage = tabState.pageHost === domain || tabState.pageHost.endsWith(`.${domain}`) || domain.endsWith(`.${tabState.pageHost}`);
    const appliesToThirdParty = tabState.thirdPartyDomains.has(domain);
    if (!appliesToPage && !appliesToThirdParty) continue;

    if (inspected.inspected.firstParty) tabState.cookiesFirstParty.push(inspected);
    else tabState.cookiesThirdParty.push(inspected);
  }

  const findings = [];
  for (const conn of tabState.connections) {
    if (!conn.thirdParty) continue;
    try {
      const u = new URL(conn.url);
      const params = Array.from(u.searchParams.entries());
      const suspiciousParams = params.filter(([k]) => /(uid|user|guid|gclid|fbclid|id|cookie|sync)/i.test(k));
      if (suspiciousParams.length) {
        findings.push({
          thirdPartyHost: u.hostname,
          url: conn.url,
          params: suspiciousParams.slice(0, 10)
        });
      }
    } catch {
      // ignore
    }
  }
  tabState.cookieSyncFindings = findings;

  computePrivacyScore(tabState);
}

browser.webRequest.onBeforeRequest.addListener(
  (details) => {
    if (details.tabId < 0) return;
    const tabState = getOrInitTabState(details.tabId);

    const pageUrl = tabState.pageUrl || details.documentUrl || details.originUrl;
    if (!pageUrl) return;

    const thirdParty = isThirdParty(details.url, pageUrl);
    const host = hostFromUrl(details.url);

    tabState.connections.push({
      url: details.url,
      host,
      thirdParty,
      type: details.type,
      method: details.method,
      timeStamp: details.timeStamp
    });
    if (thirdParty && host) tabState.thirdPartyDomains.add(host);

    if (details.type === "script" && thirdParty && isProbablySuspiciousScript(details.url)) {
      tabState.suspicious.externalScripts.push({ url: details.url, host, reason: "Heurística de URL suspeita" });
    }

  },
  { urls: ["<all_urls>"] }
);

browser.webRequest.onHeadersReceived.addListener(
  (details) => {
    if (details.tabId < 0) return;
    const tabState = getOrInitTabState(details.tabId);

    const etag = (details.responseHeaders || []).find((h) => h.name.toLowerCase() === "etag");
    if (etag && etag.value) {
      tabState.supercookies.etags.push({ url: details.url, etag: etag.value });
    }
  },
  { urls: ["<all_urls>"] },
  ["responseHeaders"]
);

browser.webRequest.onBeforeRedirect.addListener(
  (details) => {
    if (details.tabId < 0) return;
    const tabState = getOrInitTabState(details.tabId);
    tabState.redirects.push({ from: details.url, to: details.redirectUrl, type: details.type });

    if (["script", "sub_frame"].includes(details.type)) {
      tabState.suspicious.redirects.push({
        from: details.url,
        to: details.redirectUrl,
        type: details.type,
        reason: "Redirecionamento em contexto de script/iframe"
      });
    }

    computePrivacyScore(tabState);
  },
  { urls: ["<all_urls>"] }
);

browser.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status === "loading" && tab.url) {
    stateByTab.delete(tabId);
    const tabState = getOrInitTabState(tabId);
    tabState.pageUrl = tab.url;
    tabState.pageHost = hostFromUrl(tab.url);
  }

  if (changeInfo.status === "complete") {
    await refreshCookiesForTab(tabId);
  }
});

browser.tabs.onRemoved.addListener((tabId) => {
  stateByTab.delete(tabId);
});

browser.runtime.onMessage.addListener(async (msg, sender) => {
  if (msg && msg.type === "privacyInspector:fingerprintEvent") {
    const tabId = sender.tab && sender.tab.id;
    if (typeof tabId !== "number") return;
    const tabState = getOrInitTabState(tabId);

    const { api, method, detail } = msg;
    if (api === "canvas") tabState.fingerprinting.canvas += 1;
    if (api === "webgl") tabState.fingerprinting.webgl += 1;
    if (api === "audio") tabState.fingerprinting.audio += 1;
    tabState.fingerprinting.details.push({ api, method, detail, frameUrl: sender.url || null, time: Date.now() });

    computePrivacyScore(tabState);
    return;
  }

  if (msg && msg.type === "privacyInspector:storageSnapshot") {
    const tabId = sender.tab && sender.tab.id;
    if (typeof tabId !== "number") return;
    const tabState = getOrInitTabState(tabId);
    tabState.storage = msg.storage;

    computePrivacyScore(tabState);
    return;
  }

  if (msg && msg.type === "privacyInspector:getReport") {
    const tabId = msg.tabId;
    const tabState = getOrInitTabState(tabId);
    await refreshCookiesForTab(tabId);

    return {
      ...tabState,
      thirdPartyDomains: Array.from(tabState.thirdPartyDomains)
    };
  }

  if (msg && msg.type === "privacyInspector:reset") {
    const tabId = msg.tabId;
    stateByTab.delete(tabId);
    return { ok: true };
  }
});
