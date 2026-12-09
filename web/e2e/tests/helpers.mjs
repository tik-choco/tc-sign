import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect } from '@playwright/test';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const FIXTURES_DIR = path.resolve(__dirname, '..', '.fixtures');

export function loadFixtures() {
  const metaPath = path.join(FIXTURES_DIR, 'meta.json');
  if (!fs.existsSync(metaPath)) {
    throw new Error(
      `フィクスチャが見つかりません (${metaPath})。先に go run ./web/e2e/fixtures を実行してください。`
    );
  }
  const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
  return {
    meta,
    pathOf: (name) => path.join(FIXTURES_DIR, name),
  };
}

export async function installNetworkGuard(context, baseURL, { observeTcNote = false, workerProbe = '' } = {}) {
  const published = Boolean(process.env.MISTSIGN_E2E_BASE_URL);
  const base = new URL(baseURL);
  const workerURL = new URL('worker.js', base).href;
  const externalRequests = [];

  await context.route('**/*', async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    // WebKit ではネットワークを使わない Blob の読み込みも route に届く。
    if (url.protocol === 'blob:' && url.origin === base.origin) {
      await route.continue();
      return;
    }
    const isTcNote = !published && observeTcNote && url.pathname.startsWith('/tc-note/');
    if (url.origin !== base.origin || (!url.pathname.startsWith(base.pathname) && !isTcNote)) {
      externalRequests.push({ kind: 'http', method: request.method(), url: url.href });
      await route.abort('blockedbyclient');
      return;
    }

    const injectProbe = workerProbe && url.href === workerURL;
    if (!published && !injectProbe) {
      await route.continue();
      return;
    }

    // 自動転送を止め、配信範囲外へ転送される前に失敗を記録する。
    const response = await route.fetch({ maxRedirects: 0 });
    const location = response.headers().location;
    if (response.status() >= 300 && response.status() < 400 && location) {
      externalRequests.push({ kind: 'redirect', url: new URL(location, url).href });
      await route.abort('blockedbyclient');
    } else {
      // route.fetch が展開した本文を返し、長さは置換後の本文から計算させる。
      const headers = response.headers();
      delete headers['content-encoding'];
      delete headers['content-length'];
      delete headers['transfer-encoding'];
      const body = injectProbe && response.ok()
        ? (await response.text()) + '\n;\n' + workerProbe
        : await response.body();
      await route.fulfill({ response, headers, body });
    }
  });

  // routeWebSocket はブラウザの CSP 判定より前に window.WebSocket を差し替えるため使わず、
  // ブラウザが実際に外部 WebSocket 接続を生成したイベントを監視する。
  const watchPageWebSockets = (p) => {
    p.on('websocket', (ws) => {
      externalRequests.push({ kind: 'websocket', url: ws.url() });
    });
  };
  for (const p of context.pages()) {
    watchPageWebSockets(p);
  }
  context.on('page', watchPageWebSockets);

  return { externalRequests };
}

export async function waitForReady(page) {
  await expect(page.locator('#engine-status')).toContainText('準備完了', {
    timeout: 60_000,
  });
  await expect(page.locator('#verify-btn')).toBeEnabled();
}
