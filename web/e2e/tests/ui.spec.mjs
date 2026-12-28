import { test, expect } from '@playwright/test';
import { installNetworkGuard, loadFixtures, waitForReady } from './helpers.mjs';

test.describe('画面の操作(表示の色・ファイルの案内・結果への移動)', () => {
  test('表示の色を保存せずに切り替え、足りないファイルを案内し、結果まで戻る', async ({
    page,
    context,
    baseURL,
  }) => {
    const { externalRequests } = await installNetworkGuard(context, baseURL);
    const { meta, pathOf } = loadFixtures();

    await page.emulateMedia({ colorScheme: 'light' });
    await page.goto(baseURL);
    await waitForReady(page);
    await expect(page.locator('#engine-status')).toHaveAttribute('data-state', 'ready');

    // 表示の色: OS に合わせる → 明るい → 暗い → OS に合わせる
    const html = page.locator('html');
    const bg = () => page.evaluate(() => getComputedStyle(document.body).backgroundColor);
    await expect(html).not.toHaveAttribute('data-theme', /.*/);
    const lightBg = await bg();
    await page.click('#theme-btn');
    await expect(html).toHaveAttribute('data-theme', 'light');
    await page.click('#theme-btn');
    await expect(html).toHaveAttribute('data-theme', 'dark');
    expect(await bg()).not.toBe(lightBg);
    await page.click('#theme-btn');
    await expect(html).not.toHaveAttribute('data-theme', /.*/);
    expect(await bg()).toBe(lightBg);

    // 足りないファイルの案内
    const hint = page.locator('#file-hint');
    await page.setInputFiles('#file-input', pathOf('report.txt'));
    await expect(hint).toHaveText('署名ファイル(.tcsig)がまだ選ばれていません。');
    await page.click('#clear-files-btn');
    await expect(page.locator('#file-list-wrap')).toBeHidden();
    await page.setInputFiles('#file-input', pathOf('report.txt.tcsig'));
    await expect(hint).toHaveText('署名した対象ファイルがまだ選ばれていません。');
    await page.setInputFiles('#file-input', pathOf('report.txt'));
    await expect(hint).toBeHidden();

    // ドロップ領域で Enter を押すとファイルの選択が開く
    const chooser = page.waitForEvent('filechooser');
    await page.focus('#drop-zone');
    await page.keyboard.press('Enter');
    await (await chooser).setFiles([]);

    // 検証後は総合結果にフォーカスが移り、画面内に表示される
    await page.fill('#expect-did', meta.leafDid);
    await page.click('#verify-btn');
    const result = page.locator('#result-section');
    await expect(result).toHaveAttribute('data-status', 'verified');
    await expect(result).toBeFocused();
    await expect(result).toBeInViewport();

    expect(externalRequests).toEqual([]);
  });

  test('検証を始めて進捗が出ても、下の内容の位置が変わらない', async ({ page, context, baseURL }) => {
    await installNetworkGuard(context, baseURL);
    const { meta, pathOf } = loadFixtures();
    await page.goto(baseURL);
    await waitForReady(page);
    await expect(page.locator('#progress-wrap')).toBeHidden();
    await expect(page.locator('#cancel-btn')).toBeHidden();
    await page.setInputFiles('#file-input', [pathOf('large.bin'), pathOf('large.bin.tcsig')]);
    await page.fill('#expect-did', meta.leafDid);

    // 進捗が書き換わるたびに、進捗が見えている間のドロップ領域の位置を記録する
    await page.evaluate(() => {
      const top = () => document.getElementById('drop-zone').offsetTop;
      const wrap = document.getElementById('progress-wrap');
      window.__layout = { before: top(), during: [] };
      new MutationObserver(() => {
        if (getComputedStyle(wrap).visibility === 'visible') window.__layout.during.push(top());
      }).observe(wrap, { attributes: true, childList: true, subtree: true });
    });
    await page.click('#verify-btn');
    await expect(page.locator('#result-section')).toHaveAttribute('data-status', 'verified');

    const { before, during } = await page.evaluate(() => window.__layout);
    expect(during.length).toBeGreaterThan(1);
    expect([...new Set(during)]).toEqual([before]);
    await expect(page.locator('#progress-wrap')).toBeHidden();
    await expect(page.locator('#engine-status')).toBeVisible();
  });
});
