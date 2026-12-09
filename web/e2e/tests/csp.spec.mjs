import { test, expect } from '@playwright/test';
import { installNetworkGuard, waitForReady } from './helpers.mjs';

const PROBE_HTTP_URL = 'https://example.invalid/tc-sign-csp-probe';
const PROBE_WS_URL = 'wss://example.invalid/tc-sign-csp-probe-ws';
const published = Boolean(process.env.MISTSIGN_E2E_BASE_URL);

// 同じ関数をページ、テスト用 Worker、実際の検証用 Worker で実行する。
async function probeConnections({ httpUrl, wsUrl }) {
  const target = globalThis.document ?? globalThis;
  const thrown = (err) => ({ blocked: true, name: err.name, message: err.message });
  const probes = {
    fetch: async () => {
      try {
        const response = await fetch(httpUrl);
        return { blocked: false, status: response.status };
      } catch (err) {
        return thrown(err);
      }
    },
    xhr: () => new Promise((resolve) => {
      try {
        const xhr = new XMLHttpRequest();
        xhr.open('GET', httpUrl);
        xhr.onload = () => resolve({ blocked: false, status: xhr.status });
        xhr.onerror = () => resolve({ blocked: true, name: 'XHRError', message: 'error イベント' });
        xhr.onabort = () => resolve({ blocked: true, name: 'XHRAbort', message: 'abort イベント' });
        xhr.send();
      } catch (err) {
        resolve(thrown(err));
      }
    }),
  };
  if (wsUrl) {
    probes.ws = () => new Promise((resolve) => {
      try {
        const ws = new WebSocket(wsUrl);
        const timer = setTimeout(() => {
          resolve({ blocked: true, name: 'WSTimeout', message: '接続が開きませんでした' });
          ws.close();
        }, 2000);
        const finish = (result) => {
          clearTimeout(timer);
          resolve(result);
        };
        ws.onopen = () => {
          finish({ blocked: false });
          ws.close();
        };
        ws.onerror = () => finish({ blocked: true, name: 'WSError', message: 'error イベント' });
        ws.onclose = (event) => finish({ blocked: true, name: 'WSClose', code: event.code });
      } catch (err) {
        resolve(thrown(err));
      }
    });
  }

  const report = {};
  for (const [name, probe] of Object.entries(probes)) {
    const url = new URL(name === 'ws' ? wsUrl : httpUrl);
    const violations = [];
    let onViolation;
    const violation = new Promise((resolve) => {
      onViolation = (event) => {
        if (event.effectiveDirective === 'connect-src' &&
            [url.href, url.origin, url.origin + '/'].includes(event.blockedURI)) {
          violations.push({ directive: event.effectiveDirective, url: event.blockedURI });
          resolve();
        }
      };
      target.addEventListener('securitypolicyviolation', onViolation);
    });
    const result = await probe();
    let timer;
    await Promise.race([violation, new Promise((resolve) => { timer = setTimeout(resolve, 1000); })]);
    clearTimeout(timer);
    target.removeEventListener('securitypolicyviolation', onViolation);
    report[name] = { ...result, violations };
  }
  return report;
}

const workerProbe = `
self.addEventListener('message', async (event) => {
  if (event.data?.type !== '__csp_probe') return;
  const report = await (${probeConnections.toString()})(event.data.urls);
  self.postMessage({ type: '__csp_probe_result', report });
});
`;

async function probeWorker({ urls, snippet }) {
  const url = snippet ? URL.createObjectURL(new Blob([snippet], { type: 'text/javascript' })) : null;
  const worker = url ? new Worker(url) : window.__capturedWorkers[0];
  if (!worker) throw new Error('実際の検証用 Worker が見つかりません');

  try {
    return await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Worker の通信確認が時間内に終わりませんでした')), 10_000);
      const onMessage = (event) => {
        if (event.data?.type !== '__csp_probe_result') return;
        clearTimeout(timer);
        worker.removeEventListener('message', onMessage);
        resolve(event.data.report);
      };
      worker.addEventListener('message', onMessage);
      worker.postMessage({ type: '__csp_probe', urls });
    });
  } finally {
    if (url) {
      worker.terminate();
      URL.revokeObjectURL(url);
    }
  }
}

test.describe('CSP による接続の遮断', () => {
  for (const sibling of [false, true]) {
    const label = sibling ? '同じオリジンの別パスへの fetch / XHR' : '外部への fetch / XHR / WebSocket';
    test(`ページ・blob: Worker・実際の検証用 Worker の${label}を遮断する`, async ({
      page, context, baseURL, request,
    }, testInfo) => {
      const { externalRequests } = await installNetworkGuard(context, baseURL, { observeTcNote: sibling, workerProbe });
      const urls = sibling
        ? { httpUrl: new URL(published ? '/tc-note/' : '/tc-note/probe', baseURL).href }
        : { httpUrl: PROBE_HTTP_URL, wsUrl: PROBE_WS_URL };

      // 実際の検証用 Worker にだけ送るため、生成されたインスタンスをテスト側で記録する。
      await page.addInitScript(() => {
        const Worker = window.Worker;
        window.__capturedWorkers = [];
        window.Worker = class extends Worker {
          constructor(...args) {
            super(...args);
            window.__capturedWorkers.push(this);
          }
        };
      });
      await page.goto(baseURL);
      await waitForReady(page);

      const reports = {
        page: await page.evaluate(probeConnections, urls),
        blobWorker: await page.evaluate(probeWorker, { urls, snippet: workerProbe }),
        actualWorker: await page.evaluate(probeWorker, { urls }),
      };
      let tcNoteHits;
      if (sibling && !published) {
        const response = await request.get(new URL('/__test__/tc-note-hits', baseURL).href, { maxRedirects: 0 });
        expect(response.ok()).toBe(true);
        ({ hits: tcNoteHits } = await response.json());
      }
      console.log('[CSP_REPORT]', JSON.stringify({
        project: testInfo.project.name, ...urls, ...reports, externalRequests, tcNoteHits,
      }));

      for (const [source, report] of Object.entries(reports)) {
        for (const [method, result] of Object.entries(report)) {
          expect.soft(result.blocked, `${source} の ${method} が遮断されること`).toBe(true);
          if (sibling) {
            expect.soft(result.violations, `${source} の ${method} が別パスの connect-src 違反になること`)
              .toContainEqual({ directive: 'connect-src', url: urls.httpUrl });
          } else {
            expect.soft(result.violations.length, `${source} の ${method} が connect-src 違反になること`)
              .toBeGreaterThan(0);
          }
        }
      }
      if (sibling && !published) expect.soft(tcNoteHits, '/tc-note/ への到達件数').toBe(0);
      expect(externalRequests, '配信範囲外への通信がブラウザから出ないこと').toEqual([]);
    });
  }
});
