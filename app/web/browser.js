const loadingTimeout = setTimeout(() => window.fieldnoteLoadError(), 45000);
window.fieldnoteLoadError = () => {
  const loading = document.getElementById('loading');
  if (!loading) return;
  document.getElementById('loading-status').textContent = '暂时无法载入，请刷新页面重试。';
  loading.querySelector('progress')?.remove();
};
window.addEventListener('flutter-first-frame', () => {
  clearTimeout(loadingTimeout);
  document.getElementById('loading')?.remove();
}, { once: true });

const pairing = /^#local=(\d{1,5})\.([0-9a-f]{64})$/.exec(window.location.hash);
const companion = pairing && Number(pairing[1]) > 0 && Number(pairing[1]) <= 65535 && window.opener ? {
  origin:'http://127.0.0.1:' + pairing[1], token:pairing[2], parent:window.opener,
} : undefined;
if (pairing) history.replaceState(null, '', location.pathname + location.search);

function readWithCompanion(url, signal) {
  return new Promise((resolve,reject) => {
    const channel = new MessageChannel();
    const cleanup = () => {
      clearTimeout(timeout);
      channel.port1.close();
      signal.removeEventListener('abort', failed);
    };
    const failed = () => {
      cleanup();
      reject('COMPANION_UNAVAILABLE');
    };
    const timeout = setTimeout(failed, 24000);
    signal.addEventListener('abort', failed, {once:true});
    channel.port1.onmessage = ({data}) => {
      cleanup();
      if (typeof data?.text === 'string') resolve(data.text);
      else reject(data?.error || 'COMPANION_UNAVAILABLE');
    };
    try {
      companion.parent.postMessage({
        type:'read-subscription', token:companion.token, url,
      }, companion.origin, [channel.port2]);
    } catch {
      failed();
    }
  });
}

let cancelJob;
window.subscriptionPanel = {
  usesCompanion() { return Boolean(companion); },
  downloadCompanion() {
    const link = document.createElement('a');
    link.href = new URL('windows-compatibility.zip', document.baseURI);
    link.download = 'windows-compatibility.zip';
    link.click();
  },
  convert(input, onProgress) {
    return new Promise(resolve => {
      let worker;
      let finished = false;
      const controller = new AbortController();
      const timeout = setTimeout(() => finish({ error: 'TIMEOUT' }), 45000);
      function finish(result) {
        if (finished) return;
        finished = true;
        clearTimeout(timeout);
        controller.abort();
        worker?.terminate();
        cancelJob = undefined;
        resolve(result);
      }
      cancelJob = () => finish({ error: 'CANCELLED' });
      async function start() {
        const data = JSON.parse(input);
        if (companion && data.urls.trim()) {
          const urls = [...new Set(data.urls.split(/\r?\n/).map(url => url.trim()).filter(Boolean))];
          if (urls.length > 5) return finish({error:'TOO_MANY_URLS'});
          onProgress('正在通过本机组件读取订阅');
          const documents = await Promise.all(urls.map((url,index) =>
            readWithCompanion(url, controller.signal).catch(error => {
              finish({error,source:index + 1});
            }),
          ));
          if (finished) return;
          data.urls = '';
          data.documents = [...documents, ...data.documents];
        }
        worker = new Worker(new URL('converter-worker.js', document.baseURI));
        worker.onmessage = ({ data }) => {
          if (data.progress) onProgress(data.progress);
          else finish(data);
        };
        worker.onerror = () => finish({ error: 'CONVERSION_FAILED' });
        worker.postMessage(data);
      }
      start().catch(() => finish({ error: 'CONVERSION_FAILED' }));
    });
  },
  cancel() { cancelJob?.(); },
  chooseFile() {
    return new Promise(resolve => {
      const input = document.createElement('input');
      input.type = 'file';
      input.style.display = 'none';
      const finish = result => { input.remove(); resolve(result); };
      input.addEventListener('change', async () => {
        const file = input.files?.[0];
        if (!file) return finish({});
        if (file.size > 16 * 1024 * 1024) return finish({ error: 'BODY_TOO_LARGE' });
        try { finish({ text: await file.text(), name: file.name }); }
        catch { finish({ error: 'INVALID_SUBSCRIPTION' }); }
      }, { once: true });
      input.addEventListener('cancel', () => finish({}), { once: true });
      document.body.append(input);
      input.click();
    });
  },
  download(name, text) {
    const blob = new Blob([text], { type: 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = name;
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    // Safari needs the object URL to stay alive until it starts the download.
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  },
};
