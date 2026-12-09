// Node で mistsign.wasm を読み込み、標準入力のケース一覧を tcSignVerify で実行します。
import fs from 'node:fs';
import vm from 'node:vm';

const [wasmPath, wasmExecPath, casesPath] = process.argv.slice(2);
if (!wasmPath || !wasmExecPath || !casesPath) {
  console.error('usage: node run.mjs <wasm> <wasm_exec.js> <cases.json>');
  process.exit(1);
}

// wasm_exec.js をグローバル環境で読み込む。
const wasmExecCode = fs.readFileSync(wasmExecPath, 'utf8');
vm.runInThisContext(wasmExecCode, { filename: wasmExecPath });

const go = new globalThis.Go();
const wasmBytes = fs.readFileSync(wasmPath);
const { instance } = await WebAssembly.instantiate(wasmBytes, go.importObject);

// Go の main() は select {} で常駐するため、非同期で走らせたまま tcSignVerify を呼ぶ。
const runPromise = go.run(instance);
void runPromise;

if (typeof globalThis.tcSignVerify !== 'function') {
  console.error('tcSignVerify が登録されていません');
  process.exit(1);
}

const decodeB64 = (s) => {
  if (s === null || s === undefined) return undefined;
  return new Uint8Array(Buffer.from(s, 'base64'));
};

const cases = JSON.parse(fs.readFileSync(casesPath, 'utf8'));
const results = [];

for (const tc of cases) {
  let contentObj = undefined;
  let fd = null;
  let readCalls = 0;
  let maxChunk = 0;
  let lastProgress = 0;

  if (tc.content) {
    if (tc.content.filePath) {
      fd = fs.openSync(tc.content.filePath, 'r');
      const stat = fs.fstatSync(fd);
      contentObj = {
        name: tc.content.name,
        size: stat.size,
        read(offset, length) {
          readCalls++;
          if (length > maxChunk) maxChunk = length;
          const buf = Buffer.allocUnsafe(length);
          const n = fs.readSync(fd, buf, 0, length, offset);
          return new Uint8Array(buf.buffer, buf.byteOffset, n);
        },
      };
    } else {
      const data = Buffer.from(tc.content.dataB64 ?? '', 'base64');
      contentObj = {
        name: tc.content.name,
        size: data.byteLength,
        read(offset, length) {
          readCalls++;
          if (length > maxChunk) maxChunk = length;
          const end = Math.min(offset + length, data.byteLength);
          return new Uint8Array(data.subarray(offset, end));
        },
      };
    }
  }

  try {
    const req = {
      signature: decodeB64(tc.signatureB64),
      content: contentObj,
      timestamp: decodeB64(tc.timestampB64),
      roots: (tc.rootsB64 ?? []).map(decodeB64),
      revocations: (tc.revocationsB64 ?? []).map(decodeB64),
      signers: decodeB64(tc.signersB64),
      signerName: tc.signerName ?? '',
      expect: tc.expect ?? '',
      requireTimestamp: Boolean(tc.requireTimestamp),
      nowMs: tc.nowMs,
      tzName: tc.tzName,
      offsetAt(ms) {
        let minutes = tc.tzChanges[0].OffsetMinutes;
        for (const change of tc.tzChanges) {
          if (change.FromUnixMs > ms) break;
          minutes = change.OffsetMinutes;
        }
        return minutes;
      },
      onProgress(read) {
        lastProgress = read;
      },
    };
    const responseJSON = globalThis.tcSignVerify(req);
    results.push({
      name: tc.name,
      responseJSON,
      readCalls,
      maxChunk,
      lastProgress,
    });
  } finally {
    if (fd !== null) {
      fs.closeSync(fd);
    }
  }
}

process.stdout.write(JSON.stringify(results));
process.exit(0);
