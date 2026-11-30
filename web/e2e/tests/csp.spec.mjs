import { test, expect } from '@playwright/test';
import { installNetworkGuard, waitForReady } from './helpers.mjs';

const PROBE_HTTP_URL = 'https://example.invalid/tc-sign-csp-probe';
const PROBE_WS_URL = 'wss://example.invalid/tc-sign-csp-probe-ws';

// Worker 内で実行する外部通信プローブ関数(blob: Worker と実際のページ Worker の両方で使う)
const WORKER_PROBE_SNIPPET = `
self.addEventListener('message', async (ev) => {
  if (!ev.data || ev.data.type !== '__csp_probe') return;
  const httpUrl = ev.data.httpUrl;
  const wsUrl = ev.data.wsUrl;
  const violations = [];
  const onViolation = (e) => {
    violations.push({
      violatedDirective: e.violatedDirective || '',
      effectiveDirective: e.effectiveDirective || '',
      blockedURI: e.blockedURI || '',
    });
  };
  self.addEventListener('securitypolicyviolation', onViolation);

  const probeFetch = async () => {
    try {
      const res = await fetch(httpUrl);
      return { blocked: false, status: res.status };
    } catch (err) {
      return { blocked: true, name: err?.name || typeof err, message: String(err?.message || err) };
    }
  };

  const probeXHR = () => new Promise((resolve) => {
    try {
      const xhr = new XMLHttpRequest();
      xhr.open('GET', httpUrl, true);
      xhr.onload = () => resolve({ blocked: false, status: xhr.status });
      xhr.onerror = () => resolve({ blocked: true, name: 'XHRError', message: 'error event' });
      xhr.onabort = () => resolve({ blocked: true, name: 'XHRAbort', message: 'abort event' });
      xhr.send();
    } catch (err) {
      resolve({ blocked: true, name: err?.name || typeof err, message: String(err?.message || err) });
    }
  });

  const probeWS = () => new Promise((resolve) => {
    let settled = false;
    const finish = (v) => {
      if (!settled) {
        settled = true;
        resolve(v);
      }
    };
    try {
      const ws = new WebSocket(wsUrl);
      const timer = setTimeout(() => {
        try { ws.close(); } catch (_) {}
        finish({ blocked: true, name: 'WSTimeout', message: 'did not open' });
      }, 2000);
      ws.onopen = () => {
        clearTimeout(timer);
        try { ws.close(); } catch (_) {}
        finish({ blocked: false, message: 'opened' });
      };
      ws.onerror = () => {
        clearTimeout(timer);
        finish({ blocked: true, name: 'WSError', message: 'error event' });
      };
      ws.onclose = (e) => {
        clearTimeout(timer);
        finish({ blocked: true, name: 'WSClose', message: 'code=' + e.code });
      };
    } catch (err) {
      finish({ blocked: true, name: err?.name || typeof err, message: String(err?.message || err) });
    }
  });

  const fetchResult = await probeFetch();
  const xhrResult = await probeXHR();
  const wsResult = await probeWS();
  await new Promise((r) => setTimeout(r, 150));
  self.removeEventListener('securitypolicyviolation', onViolation);

  self.postMessage({
    type: '__csp_probe_result',
    fetch: fetchResult,
    xhr: xhrResult,
    ws: wsResult,
    violations,
  });
});
`;

test.describe('CSP による外部接続の遮断', () => {
  test('ページ・blob: Worker・実際のページ Worker の外部 fetch / XHR / WebSocket を遮断する', async ({
    page,
    context,
    baseURL,
  }, testInfo) => {
    const { externalRequests } = await installNetworkGuard(context, baseURL);

    // 実際のページ Worker のインスタンス参照をテスト側だけで記録し、
    // 同じオリジンの worker.js にプローブ用メッセージハンドラを追記して実 Worker の CSP を調べる。
    await page.addInitScript(() => {
      const OrigWorker = window.Worker;
      window.__capturedWorkers = [];
      window.Worker = function (...args) {
        const w = new OrigWorker(...args);
        window.__capturedWorkers.push(w);
        return w;
      };
      window.Worker.prototype = OrigWorker.prototype;
    });

    await page.route('**/worker.js', async (route) => {
      const resp = await route.fetch();
      const body = await resp.text();
      await route.fulfill({
        status: resp.status(),
        headers: resp.headers(),
        body: body + '\n;\n' + WORKER_PROBE_SNIPPET,
      });
    });

    await page.goto('/');
    await waitForReady(page);

    // 1. ページ本体からの外部接続テスト
    const pageReport = await page.evaluate(
      async ({ httpUrl, wsUrl }) => {
        const violations = [];
        const onViolation = (e) => {
          violations.push({
            violatedDirective: e.violatedDirective || '',
            effectiveDirective: e.effectiveDirective || '',
            blockedURI: e.blockedURI || '',
          });
        };
        document.addEventListener('securitypolicyviolation', onViolation);

        const fetchResult = await (async () => {
          try {
            const res = await fetch(httpUrl);
            return { blocked: false, status: res.status };
          } catch (err) {
            return {
              blocked: true,
              name: err?.name || typeof err,
              message: String(err?.message || err),
            };
          }
        })();

        const xhrResult = await new Promise((resolve) => {
          try {
            const xhr = new XMLHttpRequest();
            xhr.open('GET', httpUrl, true);
            xhr.onload = () => resolve({ blocked: false, status: xhr.status });
            xhr.onerror = () =>
              resolve({ blocked: true, name: 'XHRError', message: 'error event' });
            xhr.onabort = () =>
              resolve({ blocked: true, name: 'XHRAbort', message: 'abort event' });
            xhr.send();
          } catch (err) {
            resolve({
              blocked: true,
              name: err?.name || typeof err,
              message: String(err?.message || err),
            });
          }
        });

        const wsResult = await new Promise((resolve) => {
          let settled = false;
          const finish = (v) => {
            if (!settled) {
              settled = true;
              resolve(v);
            }
          };
          try {
            const ws = new WebSocket(wsUrl);
            const timer = setTimeout(() => {
              try {
                ws.close();
              } catch (_) {}
              finish({ blocked: true, name: 'WSTimeout', message: 'did not open' });
            }, 2000);
            ws.onopen = () => {
              clearTimeout(timer);
              try {
                ws.close();
              } catch (_) {}
              finish({ blocked: false, message: 'opened' });
            };
            ws.onerror = () => {
              clearTimeout(timer);
              finish({ blocked: true, name: 'WSError', message: 'error event' });
            };
            ws.onclose = (e) => {
              clearTimeout(timer);
              finish({ blocked: true, name: 'WSClose', message: 'code=' + e.code });
            };
          } catch (err) {
            finish({
              blocked: true,
              name: err?.name || typeof err,
              message: String(err?.message || err),
            });
          }
        });

        await new Promise((r) => setTimeout(r, 150));
        document.removeEventListener('securitypolicyviolation', onViolation);
        return { fetch: fetchResult, xhr: xhrResult, ws: wsResult, violations };
      },
      { httpUrl: PROBE_HTTP_URL, wsUrl: PROBE_WS_URL }
    );

    // 2. ページと同じ方法(blob: URL)で新しく作った Worker からの外部接続テスト
    const blobWorkerReport = await page.evaluate(
      async ({ snippet, httpUrl, wsUrl }) => {
        const docViolations = [];
        const onDocViolation = (e) => {
          docViolations.push({
            violatedDirective: e.violatedDirective || '',
            effectiveDirective: e.effectiveDirective || '',
            blockedURI: e.blockedURI || '',
          });
        };
        document.addEventListener('securitypolicyviolation', onDocViolation);

        const blob = new Blob([snippet], { type: 'text/javascript' });
        const url = URL.createObjectURL(blob);
        const w = new Worker(url);
        const result = await new Promise((resolve, reject) => {
          const timer = setTimeout(() => reject(new Error('blob worker probe timeout')), 10_000);
          w.addEventListener('message', (ev) => {
            if (ev.data && ev.data.type === '__csp_probe_result') {
              clearTimeout(timer);
              resolve(ev.data);
            }
          });
          w.addEventListener('error', (err) => {
            clearTimeout(timer);
            reject(new Error('blob worker error: ' + err.message));
          });
          w.postMessage({ type: '__csp_probe', httpUrl, wsUrl });
        });
        w.terminate();
        URL.revokeObjectURL(url);
        await new Promise((r) => setTimeout(r, 100));
        document.removeEventListener('securitypolicyviolation', onDocViolation);
        return { ...result, docViolations };
      },
      { snippet: WORKER_PROBE_SNIPPET, httpUrl: PROBE_HTTP_URL, wsUrl: PROBE_WS_URL }
    );

    // 3. 実際のページが起動した WASM Worker からの外部接続テスト
    const actualWorkerReport = await page.evaluate(
      async ({ httpUrl, wsUrl }) => {
        const docViolations = [];
        const onDocViolation = (e) => {
          docViolations.push({
            violatedDirective: e.violatedDirective || '',
            effectiveDirective: e.effectiveDirective || '',
            blockedURI: e.blockedURI || '',
          });
        };
        document.addEventListener('securitypolicyviolation', onDocViolation);

        const workers = window.__capturedWorkers || [];
        if (workers.length === 0) {
          throw new Error('実際のページ Worker が見つかりません');
        }
        const actual = workers[0];
        const result = await new Promise((resolve, reject) => {
          const timer = setTimeout(() => reject(new Error('actual worker probe timeout')), 10_000);
          const onMsg = (ev) => {
            if (ev.data && ev.data.type === '__csp_probe_result') {
              clearTimeout(timer);
              actual.removeEventListener('message', onMsg);
              resolve(ev.data);
            }
          };
          actual.addEventListener('message', onMsg);
          actual.postMessage({ type: '__csp_probe', httpUrl, wsUrl });
        });
        await new Promise((r) => setTimeout(r, 100));
        document.removeEventListener('securitypolicyviolation', onDocViolation);
        return { ...result, docViolations };
      },
      { httpUrl: PROBE_HTTP_URL, wsUrl: PROBE_WS_URL }
    );

    const summary = {
      project: testInfo.project.name,
      page: pageReport,
      blobWorker: blobWorkerReport,
      actualWorker: actualWorkerReport,
      externalRequests,
    };
    console.log('[CSP_REPORT]', JSON.stringify(summary));

    // すべて失敗して遮断され、connect-src の CSP 違反が記録されていること
    for (const [label, rep] of [
      ['page', pageReport],
      ['blobWorker', blobWorkerReport],
      ['actualWorker', actualWorkerReport],
    ]) {
      expect(rep.fetch.blocked, `${label} fetch`).toBe(true);
      expect(rep.xhr.blocked, `${label} xhr`).toBe(true);
      expect(rep.ws.blocked, `${label} ws`).toBe(true);
      const connectViolations = rep.violations.filter(
        (v) => v.effectiveDirective === 'connect-src' || v.violatedDirective.startsWith('connect-src')
      );
      expect(
        connectViolations.length,
        `${label} の connect-src 違反が 3 件(fetch/XHR/WS)記録されること`
      ).toBeGreaterThanOrEqual(3);
    }

    // 外部への要求が 1 件もブラウザの外に出ていないこと
    expect(externalRequests, '外部へのリクエストは 0 件であること').toEqual([]);
  });
});
