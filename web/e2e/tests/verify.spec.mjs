import { test, expect } from '@playwright/test';
import { installNetworkGuard, loadFixtures, waitForReady } from './helpers.mjs';

test.describe('検証フローとオフライン動作', () => {
  test.use({ timezoneId: 'Asia/Tokyo' });

  test('確認済み・署名者が未確認・無効・照合欄の空白・確認を始められない', async ({
    page,
    context,
    baseURL,
  }) => {
    const { externalRequests } = await installNetworkGuard(context, baseURL);
    const { meta, pathOf } = loadFixtures();

    await page.goto(baseURL);
    await waitForReady(page);

    // 1. 署名者が未確認(照合欄が空)
    await page.setInputFiles('#file-input', [
      pathOf('report.txt'),
      pathOf('report.txt.tcsig'),
    ]);
    await page.click('#verify-btn');

    const resultSection = page.locator('#result-section');
    await expect(resultSection).toBeVisible();
    await expect(resultSection).toHaveAttribute('data-status', 'signer-unconfirmed');
    await expect(page.locator('#result-headline')).toContainText('⚠ 署名者が未確認:');
    await expect(page.locator('#result-detail')).toContainText('相手から');
    await expect(page.locator('#download-json-btn')).toBeVisible();

    // 2. 照合欄の前後の空白・改行を許容して確認済みになる
    await page.fill('#expect-did', `  \n${meta.leafDid}\r\n  `);
    await page.click('#verify-btn');
    await expect(resultSection).toHaveAttribute('data-status', 'verified');
    await expect(page.locator('#result-headline')).toContainText(
      '✔ 確認済み: 署名は正しく、署名者はあなたが入力した DID の持ち主です'
    );
    await expect(page.locator('#detail-signer')).toContainText('署名者本人の鍵です');
    await expect(page.locator('#detail-time')).toContainText('(UTC+09:00、Asia/Tokyo)');

    // 3. 照合欄が不一致 → 無効
    await page.fill('#expect-did', meta.otherDid);
    await page.click('#verify-btn');
    await expect(resultSection).toHaveAttribute('data-status', 'invalid');
    await expect(page.locator('#result-headline')).toContainText(
      '✖ 無効: この署名は確認できませんでした'
    );
    await expect(page.locator('#result-reasons')).toContainText('期待する DID');

    // 4. 対象ファイルの改ざん → 無効
    // report.txt を取り除き、改ざん版を追加する
    const reportRow = page.locator('#file-list li', { hasText: 'report.txt' }).first();
    await reportRow.locator('button', { hasText: '取り除く' }).click();
    await page.setInputFiles('#file-input', pathOf('report-tampered.txt'));
    await page.fill('#expect-did', meta.leafDid);
    await page.click('#verify-btn');
    await expect(resultSection).toHaveAttribute('data-status', 'invalid');
    await expect(page.locator('#result-reasons')).toContainText('SHA-256');

    // 5. 対象ファイルなし → 確認を始められない
    const tamperedRow = page.locator('#file-list li', { hasText: 'report-tampered.txt' });
    await tamperedRow.locator('button', { hasText: '取り除く' }).click();
    await page.click('#verify-btn');
    await expect(resultSection).toHaveAttribute('data-status', 'error');
    await expect(page.locator('#result-headline')).toContainText('? 確認を始められませんでした');

    const storage = await page.evaluate(async () => ({
      local: localStorage.length,
      session: sessionStorage.length,
      cookie: document.cookie,
      databases: typeof globalThis.indexedDB?.databases === 'function' ? (await indexedDB.databases()).length : null,
      serviceWorkers: typeof navigator.serviceWorker?.getRegistrations === 'function'
        ? (await navigator.serviceWorker.getRegistrations()).length
        : null,
      caches: (await caches.keys()).length,
    }));
    expect(storage).toEqual({
      local: 0, session: 0, cookie: '', caches: 0,
      databases: storage.databases === null ? null : 0,
      serviceWorkers: storage.serviceWorkers === null ? null : 0,
    });
    expect(await context.storageState({ indexedDB: true })).toEqual({ cookies: [], origins: [] });
    expect(externalRequests).toEqual([]);
  });

  test('詳しい設定(Grant・時刻証明・ルート証明書・失効前・署名者の一覧)', async ({
    page,
    context,
    baseURL,
  }) => {
    const { externalRequests } = await installNetworkGuard(context, baseURL);
    const { meta, pathOf } = loadFixtures();

    await page.goto(baseURL);
    await waitForReady(page);

    await page.setInputFiles('#file-input', [
      pathOf('delegated.txt'),
      pathOf('delegated.txt.tcsig'),
      pathOf('delegated.txt.tcsig.tst'),
      pathOf('tsa-root.pem'),
      pathOf('revocation.json'),
    ]);

    await page.locator('summary.advanced-summary').click();
    await page.setInputFiles('#signers-input', pathOf('allowed-signers.txt'));
    await page.fill('#signer-name-input', meta.signerName);
    await page.check('#require-timestamp-input');

    await page.click('#verify-btn');

    const resultSection = page.locator('#result-section');
    await expect(resultSection).toHaveAttribute('data-status', 'verified');
    await expect(page.locator('#result-headline')).toContainText(
      `✔ 確認済み: 署名は正しく、署名者は${meta.signerName}です`
    );
    await expect(page.locator('#detail-signer')).toContainText('自分の代わりにファイルへ署名することを認めた別の鍵');
    await expect(page.locator('#detail-time')).toContainText('時刻証明: 確認済み');
    await expect(page.locator('#detail-revocation-list')).toContainText('失効より前に作られたと確認できたため有効');

    expect(externalRequests).toEqual([]);
  });

  test('読み込み後に通信を切っても(setOffline)検証できる', async ({
    page,
    context,
    baseURL,
  }) => {
    const { externalRequests } = await installNetworkGuard(context, baseURL);
    const { meta, pathOf } = loadFixtures();

    await page.goto(baseURL);
    await waitForReady(page);

    // 通信を完全に切る
    await context.setOffline(true);

    await page.setInputFiles('#file-input', [
      pathOf('report.txt'),
      pathOf('report.txt.tcsig'),
    ]);
    await page.fill('#expect-did', meta.leafDid);
    await page.click('#verify-btn');

    const resultSection = page.locator('#result-section');
    await expect(resultSection).toHaveAttribute('data-status', 'verified');
    await expect(page.locator('#result-headline')).toContainText('✔ 確認済み');

    await context.setOffline(false);
    expect(externalRequests).toEqual([]);
  });
});

test.describe('日時ごとの夏時間表示', () => {
  test.use({ timezoneId: 'America/New_York' });

  test('Grant の期間と署名日時をそれぞれの時点の時差で表示する', async ({
    page,
    context,
    baseURL,
  }) => {
    const { externalRequests } = await installNetworkGuard(context, baseURL);
    const { meta, pathOf } = loadFixtures();

    await page.goto(baseURL);
    await waitForReady(page);

    await page.setInputFiles('#file-input', [
      pathOf('delegated-dst.txt'),
      pathOf('delegated-dst.txt.tcsig'),
    ]);
    await page.fill('#expect-did', meta.rootDid);
    await page.click('#verify-btn');

    await expect(page.locator('#result-section')).toHaveAttribute('data-status', 'verified');
    await expect(page.locator('#detail-signer')).toContainText(
      '2026年3月1日 7:00(UTC-05:00、America/New_York) から 2026年3月15日 8:00(UTC-04:00、America/New_York)'
    );
    await expect(page.locator('#detail-time')).toContainText(
      '2026年3月10日 11:00(UTC-04:00、America/New_York)'
    );
    await expect(page.locator('#detail-time')).toContainText(
      '署名日時 (UTC): 2026-03-10 15:00:00 UTC'
    );

    expect(externalRequests).toEqual([]);
  });
});
