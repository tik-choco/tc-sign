'use strict';

(() => {
  const MAX_CLASSIFY_JSON_BYTES = 1024 * 1024; // 1 MiB

  const els = {
    resultSection: document.getElementById('result-section'),
    resultHeadline: document.getElementById('result-headline'),
    resultDetail: document.getElementById('result-detail'),
    resultReasonsWrap: document.getElementById('result-reasons-wrap'),
    resultReasons: document.getElementById('result-reasons'),
    resultDetails: document.getElementById('result-details'),
    detailSigner: document.getElementById('detail-signer'),
    detailTime: document.getElementById('detail-time'),
    detailRevocationList: document.getElementById('detail-revocation-list'),
    detailComment: document.getElementById('detail-comment'),
    detailNoticesWrap: document.getElementById('detail-notices-wrap'),
    detailNotices: document.getElementById('detail-notices'),
    resultActions: document.getElementById('result-actions'),
    downloadJsonBtn: document.getElementById('download-json-btn'),

    engineStatus: document.getElementById('engine-status'),
    progressWrap: document.getElementById('progress-wrap'),
    verifyProgress: document.getElementById('verify-progress'),
    progressText: document.getElementById('progress-text'),
    cancelBtn: document.getElementById('cancel-btn'),

    dropZone: document.getElementById('drop-zone'),
    fileInput: document.getElementById('file-input'),
    fileListWrap: document.getElementById('file-list-wrap'),
    fileList: document.getElementById('file-list'),

    expectDid: document.getElementById('expect-did'),
    timestampInput: document.getElementById('timestamp-input'),
    rootsInput: document.getElementById('roots-input'),
    revocationsInput: document.getElementById('revocations-input'),
    signersInput: document.getElementById('signers-input'),
    signersSelected: document.getElementById('signers-selected'),
    signersFilename: document.getElementById('signers-filename'),
    signersClearBtn: document.getElementById('signers-clear-btn'),
    signerNameInput: document.getElementById('signer-name-input'),
    requireTimestampInput: document.getElementById('require-timestamp-input'),

    verifyBtn: document.getElementById('verify-btn'),

    themeBtn: document.getElementById('theme-btn'),
    themeIcon: document.getElementById('theme-icon'),
    clearFilesBtn: document.getElementById('clear-files-btn'),
    fileHint: document.getElementById('file-hint'),
  };

  let wasmModule = null;
  let workerBlobUrl = null;
  let worker = null;
  let workerReady = false;
  let verifying = false;
  let nextVerifyId = 1;
  let activeVerifyId = null;
  let lastResultJSON = null;

  // 選ばれたファイル一覧: { id, file, role }
  // role: 'signature' | 'timestamp' | 'root' | 'revocation' | 'content'
  let fileEntries = [];
  let nextFileId = 1;
  let signersFile = null;

  const ROLE_LABELS = {
    signature: '署名ファイル',
    timestamp: '時刻証明',
    root: 'ルート証明書',
    revocation: '失効文書',
    content: '対象ファイル',
  };

  // 表示の色。OS の設定に合わせる → 明るい → 暗い の順に切り替える。
  // 同じオリジンの他のアプリと共有される保存領域は使わないので、選んだ色は保存しない。
  const THEMES = [
    { mode: 'auto', icon: '◐', label: '表示の色: OS の設定に合わせる' },
    { mode: 'light', icon: '☀', label: '表示の色: 明るい' },
    { mode: 'dark', icon: '☾', label: '表示の色: 暗い' },
  ];
  const THEME_COLORS = { light: '#f6f7f9', dark: '#0d0e12' };
  let themeIndex = 0;

  function applyTheme() {
    const theme = THEMES[themeIndex];
    const root = document.documentElement;
    if (theme.mode === 'auto') {
      delete root.dataset.theme;
    } else {
      root.dataset.theme = theme.mode;
    }
    // ブラウザのツールバーの色も合わせる
    for (const meta of document.querySelectorAll('meta[name="theme-color"]')) {
      const media = meta.getAttribute('media') || '';
      const osDark = media.includes('dark');
      const effective = theme.mode === 'auto' ? (osDark ? 'dark' : 'light') : theme.mode;
      meta.setAttribute('content', THEME_COLORS[effective]);
    }
    els.themeIcon.textContent = theme.icon;
    els.themeBtn.setAttribute('aria-label', theme.label + '(押すと切り替え)');
    els.themeBtn.title = theme.label;
  }

  function setEngineStatus(text, state) {
    els.engineStatus.textContent = text;
    els.engineStatus.dataset.state = state;
  }

  function formatSize(bytes) {
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KiB';
    return (bytes / (1024 * 1024)).toFixed(1) + ' MiB';
  }

  function detectTimezoneName() {
    try {
      return Intl.DateTimeFormat().resolvedOptions().timeZone || '';
    } catch (_) {
      return '';
    }
  }

  async function classifyFile(file, forcedRole) {
    if (forcedRole) {
      return forcedRole;
    }
    const lower = file.name.toLowerCase();
    if (lower.endsWith('.tcsig')) return 'signature';
    if (lower.endsWith('.tst')) return 'timestamp';
    if (lower.endsWith('.pem') || lower.endsWith('.crt') || lower.endsWith('.cer')) {
      return 'root';
    }
    if (lower.endsWith('.json') && file.size > 0 && file.size <= MAX_CLASSIFY_JSON_BYTES) {
      try {
        const text = await file.text();
        const parsed = JSON.parse(text);
        if (parsed && typeof parsed === 'object' && parsed.type === 'tc-sign:revocation') {
          return 'revocation';
        }
      } catch (_) {
        // 失効文書でなければ対象ファイルとして扱う
      }
    }
    return 'content';
  }

  async function addFiles(fileList, forcedRole) {
    const files = Array.from(fileList || []);
    for (const file of files) {
      const role = await classifyFile(file, forcedRole);
      if (role === 'signature' || role === 'timestamp') {
        // 署名ファイル・時刻証明は最後に選んだ 1 つに置き換える
        fileEntries = fileEntries.filter((entry) => entry.role !== role);
      } else {
        // 同名・同役割の重複を避けて差し替える
        fileEntries = fileEntries.filter(
          (entry) => !(entry.role === role && entry.file.name === file.name)
        );
      }
      fileEntries.push({ id: nextFileId++, file, role });
    }
    renderFileList();
  }

  function clearFiles() {
    fileEntries = [];
    renderFileList();
  }

  // 検証に足りないものを、選んだファイルの一覧の下に案内する
  function fileHintText() {
    const hasSignature = fileEntries.some((e) => e.role === 'signature');
    const contentCount = fileEntries.filter((e) => e.role === 'content').length;
    if (!hasSignature && contentCount === 0) {
      return '検証する対象ファイルと、署名ファイル(.tcsig)を選んでください。';
    }
    if (!hasSignature) {
      return '署名ファイル(.tcsig)がまだ選ばれていません。';
    }
    if (contentCount === 0) {
      return '署名した対象ファイルがまだ選ばれていません。';
    }
    return '';
  }

  function removeFile(id) {
    fileEntries = fileEntries.filter((entry) => entry.id !== id);
    renderFileList();
  }

  function clearChildren(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function renderFileList() {
    clearChildren(els.fileList);
    if (fileEntries.length === 0) {
      els.fileListWrap.hidden = true;
      return;
    }
    els.fileListWrap.hidden = false;
    const hint = fileHintText();
    els.fileHint.textContent = hint;
    els.fileHint.hidden = hint === '';
    for (const entry of fileEntries) {
      const li = document.createElement('li');
      li.className = 'file-list-item';

      const info = document.createElement('div');
      info.className = 'file-info';

      const badge = document.createElement('span');
      badge.className = 'file-role';
      badge.dataset.role = entry.role;
      badge.textContent = ROLE_LABELS[entry.role] || 'ファイル';

      const name = document.createElement('span');
      name.className = 'file-name';
      name.textContent = entry.file.name;

      const size = document.createElement('span');
      size.className = 'file-size';
      size.textContent = '(' + formatSize(entry.file.size) + ')';

      info.appendChild(badge);
      info.appendChild(name);
      info.appendChild(size);

      const removeBtn = document.createElement('button');
      removeBtn.type = 'button';
      removeBtn.className = 'btn btn-small';
      removeBtn.textContent = '取り除く';
      removeBtn.setAttribute('aria-label', entry.file.name + ' を取り除く');
      removeBtn.addEventListener('click', () => removeFile(entry.id));

      li.appendChild(info);
      li.appendChild(removeBtn);
      els.fileList.appendChild(li);
    }
  }

  function renderSignersSelected() {
    if (!signersFile) {
      els.signersSelected.hidden = true;
      els.signersFilename.textContent = '';
      return;
    }
    els.signersSelected.hidden = false;
    els.signersFilename.textContent = signersFile.name + ' (' + formatSize(signersFile.size) + ')';
  }

  function renderExplainItem(container, item) {
    if (!item) {
      container.hidden = true;
      return;
    }
    container.hidden = false;
    container.className = 'detail-item';
    if (item.kind === 'warn') {
      container.classList.add('detail-item-warn');
    } else if (item.kind === 'error') {
      container.classList.add('detail-item-error');
    }
    const textEl = container.querySelector('.detail-text');
    const metaEl = container.querySelector('.detail-meta');
    textEl.textContent = item.text || '';
    clearChildren(metaEl);
    if (Array.isArray(item.details) && item.details.length > 0) {
      metaEl.hidden = false;
      for (const line of item.details) {
        const li = document.createElement('li');
        li.textContent = line;
        metaEl.appendChild(li);
      }
    } else {
      metaEl.hidden = true;
    }
  }

  function showExplanation(explanation, resultObj) {
    els.resultSection.hidden = false;
    els.resultSection.dataset.status = explanation.status || 'error';
    els.resultHeadline.textContent = explanation.headline || '';

    if (explanation.detail) {
      els.resultDetail.hidden = false;
      els.resultDetail.textContent = explanation.detail;
    } else {
      els.resultDetail.hidden = true;
      els.resultDetail.textContent = '';
    }

    clearChildren(els.resultReasons);
    if (Array.isArray(explanation.reasons) && explanation.reasons.length > 0) {
      els.resultReasonsWrap.hidden = false;
      for (const reason of explanation.reasons) {
        const li = document.createElement('li');
        li.textContent = reason;
        els.resultReasons.appendChild(li);
      }
    } else {
      els.resultReasonsWrap.hidden = true;
    }

    let hasAnyDetail = false;

    renderExplainItem(els.detailSigner, explanation.signerKey || null);
    if (explanation.signerKey) hasAnyDetail = true;

    renderExplainItem(els.detailTime, explanation.time || null);
    if (explanation.time) hasAnyDetail = true;

    clearChildren(els.detailRevocationList);
    if (Array.isArray(explanation.revocation) && explanation.revocation.length > 0) {
      els.detailRevocationList.hidden = false;
      hasAnyDetail = true;
      for (const revItem of explanation.revocation) {
        const box = document.createElement('div');
        box.className = 'detail-item';
        if (revItem.kind === 'warn') {
          box.classList.add('detail-item-warn');
        } else if (revItem.kind === 'error') {
          box.classList.add('detail-item-error');
        }
        const p = document.createElement('p');
        p.className = 'detail-text';
        p.textContent = revItem.text || '';
        box.appendChild(p);
        if (Array.isArray(revItem.details) && revItem.details.length > 0) {
          const ul = document.createElement('ul');
          ul.className = 'detail-meta';
          for (const d of revItem.details) {
            const li = document.createElement('li');
            li.textContent = d;
            ul.appendChild(li);
          }
          box.appendChild(ul);
        }
        els.detailRevocationList.appendChild(box);
      }
    } else {
      els.detailRevocationList.hidden = true;
    }

    if (typeof explanation.comment === 'string') {
      els.detailComment.hidden = false;
      els.detailComment.querySelector('.detail-text').textContent = 'コメント: ' + explanation.comment;
      hasAnyDetail = true;
    } else {
      els.detailComment.hidden = true;
    }

    clearChildren(els.detailNotices);
    if (Array.isArray(explanation.notices) && explanation.notices.length > 0) {
      els.detailNoticesWrap.hidden = false;
      hasAnyDetail = true;
      for (const notice of explanation.notices) {
        const li = document.createElement('li');
        li.textContent = notice;
        els.detailNotices.appendChild(li);
      }
    } else {
      els.detailNoticesWrap.hidden = true;
    }

    els.resultDetails.hidden = !hasAnyDetail;

    if (resultObj) {
      lastResultJSON = JSON.stringify(resultObj, null, 2) + '\n';
      els.resultActions.hidden = false;
    } else {
      lastResultJSON = null;
      els.resultActions.hidden = true;
    }
  }

  // 検証ボタンは画面の下にあるので、結果が出たら総合結果まで戻して読み上げの位置も移す
  function revealResult() {
    const reduceMotion = window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    els.resultSection.scrollIntoView({ block: 'start', behavior: reduceMotion ? 'auto' : 'smooth' });
    els.resultSection.focus({ preventScroll: true });
  }

  function showStartError(message) {
    showExplanation(
      {
        status: 'error',
        mark: '?',
        headline: '? 確認を始められませんでした',
        detail: message,
      },
      null
    );
  }

  function setVerifyingState(active, totalBytes) {
    verifying = active;
    els.verifyBtn.disabled = active || !workerReady;
    els.engineStatus.classList.toggle('is-covered', active);
    if (active) {
      els.progressWrap.hidden = false;
      els.verifyProgress.max = totalBytes > 0 ? totalBytes : 1;
      els.verifyProgress.value = 0;
      els.progressText.textContent = totalBytes > 0
        ? '読み込み中: 0 B / ' + formatSize(totalBytes)
        : '検証中…';
    } else {
      els.progressWrap.hidden = true;
    }
  }

  function spawnWorker() {
    if (worker) {
      worker.terminate();
      worker = null;
    }
    workerReady = false;
    els.verifyBtn.disabled = true;

    const w = new Worker(workerBlobUrl);
    worker = w;

    w.addEventListener('message', (event) => {
      if (w !== worker) return;
      const msg = event.data;
      if (!msg || typeof msg !== 'object') return;

      if (msg.type === 'ready') {
        workerReady = true;
        setEngineStatus('準備完了(読み込み後は通信を切っても検証できます)', 'ready');
        if (!verifying) {
          els.verifyBtn.disabled = false;
        }
        return;
      }

      if (msg.type === 'init-error' || msg.type === 'fatal') {
        workerReady = false;
        setVerifyingState(false, 0);
        setEngineStatus(msg.error || '検証プログラムの起動に失敗しました', 'error');
        showStartError(msg.error || '検証プログラムの起動に失敗しました');
        return;
      }

      if (msg.type === 'progress' && msg.id === activeVerifyId) {
        const total = msg.total || 0;
        const read = msg.read || 0;
        if (total > 0) {
          els.verifyProgress.max = total;
          els.verifyProgress.value = Math.min(read, total);
          const pct = Math.min(100, Math.round((read / total) * 100));
          els.progressText.textContent =
            '読み込み中: ' + formatSize(read) + ' / ' + formatSize(total) + ' (' + pct + '%)';
        }
        return;
      }

      if (msg.type === 'result' && msg.id === activeVerifyId) {
        activeVerifyId = null;
        setVerifyingState(false, 0);
        const resp = msg.response;
        if (resp && resp.explanation) {
          showExplanation(resp.explanation, resp.result || null);
        } else {
          showStartError('検証結果を受け取れませんでした');
        }
        revealResult();
        return;
      }

      if (msg.type === 'error' && msg.id === activeVerifyId) {
        activeVerifyId = null;
        setVerifyingState(false, 0);
        showStartError(msg.error || '検証中にエラーが発生しました');
        revealResult();
      }
    });

    w.addEventListener('error', (err) => {
      if (w !== worker) return;
      activeVerifyId = null;
      workerReady = false;
      setVerifyingState(false, 0);
      const text = '検証用 Worker でエラーが発生しました: ' + (err.message || '');
      setEngineStatus(text, 'error');
      showStartError(text);
    });

    w.postMessage({ type: 'init', module: wasmModule });
  }

  async function initEngine() {
    try {
      const wasmPromise = (async () => {
        const resp = await fetch('mistsign.wasm');
        if (!resp.ok) {
          throw new Error('mistsign.wasm の取得に失敗しました (' + resp.status + ')');
        }
        if (typeof WebAssembly.compileStreaming === 'function') {
          try {
            return await WebAssembly.compileStreaming(resp.clone());
          } catch (_) {
            // MIME type などで compileStreaming が使えない場合のフォールバック
          }
        }
        const bytes = await resp.arrayBuffer();
        return await WebAssembly.compile(bytes);
      })();

      const [compiled, wasmExecText, workerText] = await Promise.all([
        wasmPromise,
        fetch('wasm_exec.js').then((r) => {
          if (!r.ok) throw new Error('wasm_exec.js の取得に失敗しました (' + r.status + ')');
          return r.text();
        }),
        fetch('worker.js').then((r) => {
          if (!r.ok) throw new Error('worker.js の取得に失敗しました (' + r.status + ')');
          return r.text();
        }),
      ]);

      wasmModule = compiled;
      const blob = new Blob([wasmExecText, '\n;\n', workerText], { type: 'text/javascript' });
      workerBlobUrl = URL.createObjectURL(blob);
      spawnWorker();
    } catch (err) {
      const text = '検証プログラムを読み込めませんでした: ' + String(err);
      setEngineStatus(text, 'error');
      showStartError(text);
    }
  }

  async function resolveContentCandidate(signatureFile, candidates) {
    if (candidates.length === 0) {
      return { file: null, error: null };
    }
    if (candidates.length === 1) {
      return { file: candidates[0], error: null };
    }
    // 候補が 2 つ以上あるときは、.tcsig に記録されたファイル名と一致するものを選ぶ
    if (signatureFile && signatureFile.size <= MAX_CLASSIFY_JSON_BYTES) {
      try {
        const parsed = JSON.parse(await signatureFile.text());
        const recordedName = parsed && parsed.file && typeof parsed.file.name === 'string'
          ? parsed.file.name
          : '';
        if (recordedName) {
          const matched = candidates.filter((f) => f.name === recordedName);
          if (matched.length === 1) {
            return { file: matched[0], error: null };
          }
        }
      } catch (_) {
        // 署名ファイルの解析は Go 側で行う
      }
    }
    return {
      file: null,
      error: '対象ファイルの候補が複数あります。検証したい対象ファイルを 1 つだけ残して、ほかのファイルを取り除いてください。',
    };
  }

  async function startVerification() {
    if (!workerReady || verifying) {
      return;
    }
    const sigEntry = fileEntries.find((e) => e.role === 'signature') || null;
    const tsEntry = fileEntries.find((e) => e.role === 'timestamp') || null;
    const rootFiles = fileEntries.filter((e) => e.role === 'root').map((e) => e.file);
    const revocationFiles = fileEntries.filter((e) => e.role === 'revocation').map((e) => e.file);
    const contentCandidates = fileEntries.filter((e) => e.role === 'content').map((e) => e.file);

    const resolved = await resolveContentCandidate(sigEntry ? sigEntry.file : null, contentCandidates);
    if (resolved.error) {
      showStartError(resolved.error);
      revealResult();
      return;
    }

    const id = nextVerifyId++;
    activeVerifyId = id;
    const contentFile = resolved.file;
    setVerifyingState(true, contentFile ? contentFile.size : 0);

    worker.postMessage({
      type: 'verify',
      id,
      signature: sigEntry ? sigEntry.file : null,
      content: contentFile,
      timestamp: tsEntry ? tsEntry.file : null,
      roots: rootFiles,
      revocations: revocationFiles,
      signers: signersFile,
      signerName: els.signerNameInput.value,
      expect: els.expectDid.value,
      requireTimestamp: els.requireTimestampInput.checked,
      nowMs: Date.now(),
      tzName: detectTimezoneName(),
    });
  }

  function cancelVerification() {
    if (!verifying) return;
    activeVerifyId = null;
    setVerifyingState(false, 0);
    setEngineStatus('検証を中止しました。検証プログラムを再起動しています…', 'loading');
    showStartError('検証を中止しました。');
    spawnWorker();
  }

  function downloadResultJson() {
    if (!lastResultJSON) return;
    const blob = new Blob([lastResultJSON], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'mistsign-result.json';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // イベント登録
  els.fileInput.addEventListener('change', async () => {
    await addFiles(els.fileInput.files, null);
    els.fileInput.value = '';
  });

  els.timestampInput.addEventListener('change', async () => {
    await addFiles(els.timestampInput.files, 'timestamp');
    els.timestampInput.value = '';
  });

  els.rootsInput.addEventListener('change', async () => {
    await addFiles(els.rootsInput.files, 'root');
    els.rootsInput.value = '';
  });

  els.revocationsInput.addEventListener('change', async () => {
    await addFiles(els.revocationsInput.files, 'revocation');
    els.revocationsInput.value = '';
  });

  els.signersInput.addEventListener('change', () => {
    signersFile = els.signersInput.files && els.signersInput.files[0] ? els.signersInput.files[0] : null;
    els.signersInput.value = '';
    renderSignersSelected();
  });

  els.signersClearBtn.addEventListener('click', () => {
    signersFile = null;
    renderSignersSelected();
  });

  els.themeBtn.addEventListener('click', () => {
    themeIndex = (themeIndex + 1) % THEMES.length;
    applyTheme();
  });

  els.clearFilesBtn.addEventListener('click', () => {
    clearFiles();
  });

  // ドロップ領域にフォーカスがあるときは Enter / Space でファイルを選べるようにする
  els.dropZone.addEventListener('keydown', (event) => {
    if (event.target !== els.dropZone) return;
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      els.fileInput.click();
    }
  });

  els.dropZone.addEventListener('dragover', (event) => {
    event.preventDefault();
    els.dropZone.classList.add('is-dragover');
  });

  els.dropZone.addEventListener('dragleave', (event) => {
    // 子要素への移動では枠の強調を消さない
    if (event.relatedTarget && els.dropZone.contains(event.relatedTarget)) return;
    els.dropZone.classList.remove('is-dragover');
  });

  els.dropZone.addEventListener('drop', async (event) => {
    event.preventDefault();
    els.dropZone.classList.remove('is-dragover');
    if (event.dataTransfer && event.dataTransfer.files) {
      await addFiles(event.dataTransfer.files, null);
    }
  });

  els.verifyBtn.addEventListener('click', () => {
    void startVerification();
  });

  els.cancelBtn.addEventListener('click', () => {
    cancelVerification();
  });

  els.downloadJsonBtn.addEventListener('click', () => {
    downloadResultJson();
  });

  applyTheme();
  void initEngine();
})();
