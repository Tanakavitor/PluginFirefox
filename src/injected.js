(() => {
  const post = (payload) => {
    try {
      window.postMessage({ __privacyInspector: true, ...payload }, '*');
    } catch {
 
    }
  };

  const safeWrap = (obj, methodName, api, detailFn) => {
    const original = obj && obj[methodName];
    if (!original || original.__privacyInspectorWrapped) return;

    const wrapped = function (...args) {
      try {
        post({ type: 'fingerprint', api, method: methodName, detail: detailFn ? detailFn(args) : null });
      } catch {
      }
      return original.apply(this, args);
    };

    wrapped.__privacyInspectorWrapped = true;
    obj[methodName] = wrapped;
  };

  if (window.HTMLCanvasElement && HTMLCanvasElement.prototype) {
    safeWrap(HTMLCanvasElement.prototype, 'toDataURL', 'canvas', () => null);
    safeWrap(CanvasRenderingContext2D && CanvasRenderingContext2D.prototype, 'getImageData', 'canvas', (args) => ({ w: args[2], h: args[3] }));
  }

  const wrapWebGL = (proto) => {
    if (!proto) return;
    safeWrap(proto, 'getParameter', 'webgl', (args) => ({ pname: args[0] }));
    safeWrap(proto, 'getExtension', 'webgl', (args) => ({ name: args[0] }));
  };
  wrapWebGL(window.WebGLRenderingContext && WebGLRenderingContext.prototype);
  wrapWebGL(window.WebGL2RenderingContext && WebGL2RenderingContext.prototype);

  const audioProto = window.AudioContext && AudioContext.prototype;
  if (audioProto) {
    safeWrap(audioProto, 'createOscillator', 'audio', () => null);
    safeWrap(audioProto, 'createDynamicsCompressor', 'audio', () => null);
  }

  // Storage snapshot helper
  const snapshotStorage = async () => {
    const storage = { localStorage: [], sessionStorage: [], indexedDB: [] };

    const addStorage = (name, store) => {
      if (!store) return;
      try {
        for (let i = 0; i < store.length; i++) {
          const key = store.key(i);
          const val = store.getItem(key);
          storage[name].push({ key, bytes: val ? new Blob([val]).size : 0 });
        }
      } catch {
      }
    };

    addStorage('localStorage', window.localStorage);
    addStorage('sessionStorage', window.sessionStorage);

    try {
      if (indexedDB && typeof indexedDB.databases === 'function') {
        const dbs = await indexedDB.databases();
        for (const db of dbs) {
          storage.indexedDB.push({ name: db.name || '(unknown)', version: db.version || null });
        }
      } else {
        storage.indexedDB.push({ name: '(não suportado: indexedDB.databases)', version: null });
      }
    } catch {
      storage.indexedDB.push({ name: '(erro ao enumerar)', version: null });
    }

    post({ type: 'storageSnapshot', storage });
  };

  snapshotStorage();
  window.addEventListener('storage', () => snapshotStorage());

  window.addEventListener('load', () => {
    setTimeout(() => snapshotStorage(), 0);
  });
})();
