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

/**
 * ローカル静的サーバー以外へのすべての通信を遮断して記録します。
 */
export async function installNetworkGuard(context, baseURL) {
  const allowedOrigin = new URL(baseURL).origin;
  const externalRequests = [];

  await context.route('**/*', async (route) => {
    const url = route.request().url();
    if (
      url.startsWith(allowedOrigin + '/') ||
      url === allowedOrigin ||
      url.startsWith('blob:' + allowedOrigin + '/')
    ) {
      await route.continue();
      return;
    }
    externalRequests.push({
      kind: 'http',
      method: route.request().method(),
      resourceType: route.request().resourceType(),
      url,
    });
    await route.abort('blockedbyclient');
  });

  // routeWebSocket はブラウザの CSP 判定より前に window.WebSocket を差し替えるため使わず、
  // ブラウザが実際に外部 WebSocket 接続を生成したイベントを監視する。
  const watchPageWebSockets = (p) => {
    p.on('websocket', (ws) => {
      const url = ws.url();
      if (!url.startsWith('ws://127.0.0.1:') && !url.startsWith('wss://127.0.0.1:')) {
        externalRequests.push({
          kind: 'websocket',
          url,
        });
      }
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
