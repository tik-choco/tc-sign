import { test, expect } from '@playwright/test';
import { installNetworkGuard, loadFixtures, waitForReady } from './helpers.mjs';

test.describe('大きなファイルの検証と画面の応答性', () => {
  test('検証中も requestAnimationFrame の間隔が 250ms を超えない', async ({
    page,
    context,
    baseURL,
  }, testInfo) => {
    const { externalRequests } = await installNetworkGuard(context, baseURL);
    const { meta, pathOf } = loadFixtures();

    await page.goto(baseURL);
    await waitForReady(page);

    await page.setInputFiles('#file-input', [
      pathOf('large.bin'),
      pathOf('large.bin.tcsig'),
    ]);
    await page.fill('#expect-did', meta.leafDid);

    // 検証開始から完了まで rAF の間隔を計測する
    await page.evaluate(() => {
      window.__rafStats = {
        running: true,
        frames: 0,
        maxGapMs: 0,
        lastTs: performance.now(),
        startTs: performance.now(),
      };
      const tick = (now) => {
        const s = window.__rafStats;
        if (!s.running) return;
        const gap = now - s.lastTs;
        if (s.frames > 0 && gap > s.maxGapMs) {
          s.maxGapMs = gap;
        }
        s.lastTs = now;
        s.frames++;
        requestAnimationFrame(tick);
      };
      requestAnimationFrame(tick);
    });

    await page.click('#verify-btn');
    await expect(page.locator('#result-section')).toHaveAttribute('data-status', 'verified', {
      timeout: 90_000,
    });

    const stats = await page.evaluate(() => {
      window.__rafStats.running = false;
      return {
        elapsedMs: Math.round(performance.now() - window.__rafStats.startTs),
        maxGapMs: Math.round(window.__rafStats.maxGapMs),
        frames: window.__rafStats.frames,
      };
    });

    console.log(
      `[LARGE_FILE_BENCH] project=${testInfo.project.name} size=${meta.largeMB}MiB elapsedMs=${stats.elapsedMs} maxRafGapMs=${stats.maxGapMs} frames=${stats.frames}`
    );

    expect(
      stats.maxGapMs,
      `rAF の最大間隔が 250ms を超えました (${stats.maxGapMs}ms)`
    ).toBeLessThanOrEqual(250);
    expect(externalRequests).toEqual([]);
  });
});
