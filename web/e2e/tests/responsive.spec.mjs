import { test, expect } from '@playwright/test';
import { installNetworkGuard, loadFixtures, waitForReady } from './helpers.mjs';

test.describe('狭い画面(iPhone 含む)の表示と操作', () => {
  test('長いファイル名と DID で横にはみ出さず、ファイルを選ぶボタンで検証できる', async ({
    page,
    context,
    baseURL,
  }) => {
    const { externalRequests } = await installNetworkGuard(context, baseURL);
    const { meta, pathOf } = loadFixtures();

    await page.goto(baseURL);
    await waitForReady(page);

    // 「ファイルを選ぶ」ボタンが表示されており、指で押せる大きさ(44px 以上)であること
    const pickerLabel = page.locator('label[for="file-input"]');
    await expect(pickerLabel).toBeVisible();
    await expect(pickerLabel).toHaveText('ファイルを選ぶ');
    const box = await pickerLabel.boundingBox();
    expect(box).not.toBeNull();
    expect(box.height).toBeGreaterThanOrEqual(44);

    // ファイルを選ぶボタン経由(同じ input)で長いファイル名と .tcsig を選択
    await page.setInputFiles('#file-input', [
      pathOf(meta.longFilename),
      pathOf(meta.longFilename + '.tcsig'),
    ]);
    await page.fill('#expect-did', meta.leafDid);
    await page.click('#verify-btn');

    const resultSection = page.locator('#result-section');
    await expect(resultSection).toHaveAttribute('data-status', 'verified');

    // 横スクロールが出ていないこと
    const overflow = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }));
    expect(
      overflow.scrollWidth,
      `横にはみ出しています: scrollWidth=${overflow.scrollWidth}, clientWidth=${overflow.clientWidth}`
    ).toBeLessThanOrEqual(overflow.clientWidth);

    expect(externalRequests).toEqual([]);
  });
});
