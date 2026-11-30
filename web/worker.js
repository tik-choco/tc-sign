// このファイルは wasm_exec.js と連結した Blob から Worker として起動されます。
// Worker の中では fetch も importScripts も使いません。

'use strict';

const MAX_SMALL_FILE = 1024 * 1024 + 1; // 1 MiB + 1 byte(上限超過の判定は Go 側で行う)
const MAX_TIMESTAMP_READ = 64 * 1024 + 1; // 64 KiB + 1 byte
const PROGRESS_INTERVAL_MS = 50;

let wasmReady = false;
let readerSync = null;

function getReader() {
  if (!readerSync) {
    readerSync = new FileReaderSync();
  }
  return readerSync;
}

function readSmallFile(file, maxBytes) {
  if (!file) {
    return undefined;
  }
  const slice = file.size > maxBytes ? file.slice(0, maxBytes) : file;
  const buf = getReader().readAsArrayBuffer(slice);
  return new Uint8Array(buf);
}

self.addEventListener('message', async (event) => {
  const msg = event.data;
  if (!msg || typeof msg !== 'object') {
    return;
  }

  if (msg.type === 'init') {
    try {
      const go = new globalThis.Go();
      const instance = await WebAssembly.instantiate(msg.module, go.importObject);
      const runPromise = go.run(instance);
      runPromise.catch((err) => {
        self.postMessage({
          type: 'fatal',
          error: '検証プログラムが異常終了しました: ' + String(err),
        });
      });
      if (typeof globalThis.tcSignVerify !== 'function') {
        throw new Error('tcSignVerify の初期化に失敗しました');
      }
      wasmReady = true;
      self.postMessage({ type: 'ready' });
    } catch (err) {
      self.postMessage({
        type: 'init-error',
        error: '検証プログラムの起動に失敗しました: ' + String(err),
      });
    }
    return;
  }

  if (msg.type === 'verify') {
    if (!wasmReady) {
      self.postMessage({
        type: 'error',
        id: msg.id,
        error: '検証プログラムの準備が完了していません',
      });
      return;
    }

    try {
      const signature = readSmallFile(msg.signature, MAX_SMALL_FILE);
      const timestamp = readSmallFile(msg.timestamp, MAX_TIMESTAMP_READ);
      const signers = readSmallFile(msg.signers, MAX_SMALL_FILE);
      const roots = Array.isArray(msg.roots)
        ? msg.roots.map((f) => readSmallFile(f, MAX_SMALL_FILE))
        : [];
      const revocations = Array.isArray(msg.revocations)
        ? msg.revocations.map((f) => readSmallFile(f, MAX_SMALL_FILE))
        : [];

      const contentFile = msg.content || null;
      const totalSize = contentFile ? contentFile.size : 0;
      let lastReported = 0;

      const contentObj = contentFile
        ? {
            name: contentFile.name,
            size: contentFile.size,
            read(offset, length) {
              const end = Math.min(offset + length, contentFile.size);
              if (offset >= contentFile.size || end <= offset) {
                return new Uint8Array(0);
              }
              const buf = getReader().readAsArrayBuffer(contentFile.slice(offset, end));
              return new Uint8Array(buf);
            },
          }
        : undefined;

      const req = {
        signature,
        content: contentObj,
        timestamp,
        roots,
        revocations,
        signers,
        signerName: typeof msg.signerName === 'string' ? msg.signerName : '',
        expect: typeof msg.expect === 'string' ? msg.expect : '',
        requireTimestamp: Boolean(msg.requireTimestamp),
        nowMs: typeof msg.nowMs === 'number' ? msg.nowMs : Date.now(),
        tzOffsetMinutes: typeof msg.tzOffsetMinutes === 'number' ? msg.tzOffsetMinutes : 0,
        tzLabel: typeof msg.tzLabel === 'string' ? msg.tzLabel : '',
        onProgress(readBytes) {
          const now = Date.now();
          if (readBytes >= totalSize || now - lastReported >= PROGRESS_INTERVAL_MS) {
            lastReported = now;
            self.postMessage({
              type: 'progress',
              id: msg.id,
              read: readBytes,
              total: totalSize,
            });
          }
        },
      };

      const rawJSON = globalThis.tcSignVerify(req);
      const response = JSON.parse(rawJSON);
      self.postMessage({
        type: 'result',
        id: msg.id,
        response,
      });
    } catch (err) {
      self.postMessage({
        type: 'error',
        id: msg.id,
        error: '検証中にエラーが発生しました: ' + String(err),
      });
    }
  }
});
