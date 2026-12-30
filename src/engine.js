// Lê os arquivos e roda a análise. Num Worker quando o navegador tem (arquivos de centenas de MB
// não travam a página); direto na página como reserva (e nos testes, com jsdom).
import { createParser } from '../shared/parse.js';
import { analyze } from '../shared/detect.js';

const isGzip = (name) => /\.gz$/i.test(name);

async function* chunksOf(file) {
  if (typeof file.stream === 'function' && typeof TextDecoderStream !== 'undefined') {
    let stream = file.stream();
    if (isGzip(file.name)) {
      if (typeof DecompressionStream === 'undefined') throw new Error(`${file.name}: este navegador não descompacta .gz; descompacte antes (gunzip).`);
      stream = stream.pipeThrough(new DecompressionStream('gzip'));
    }
    const reader = stream.pipeThrough(new TextDecoderStream()).getReader();
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return;
      yield value;
    }
  }
  if (isGzip(file.name)) throw new Error(`${file.name}: descompacte antes (gunzip).`);
  yield await file.text();
}

/** Processa uma lista de File/Blob com nome. Usado pelo Worker e como reserva. */
export async function runAnalysis(files, options = {}, onProgress = () => {}) {
  const records = [];
  const perFile = [];
  const total = files.reduce((s, f) => s + (f.size ?? 0), 0) || 1;
  let read = 0;
  for (const file of files) {
    const parser = createParser({ year: options.year ?? null, onRecords: (r) => records.push(...r) });
    try {
      for await (const chunk of chunksOf(file)) {
        parser.push(chunk);
        read += isGzip(file.name) ? 0 : chunk.length;
        onProgress({ file: file.name, fraction: Math.min(1, read / total) });
      }
      const stats = parser.end();
      perFile.push({ name: file.name, size: file.size, ...stats });
    } catch (err) {
      perFile.push({ name: file.name, size: file.size, error: err.message });
    }
    if (isGzip(file.name)) read += file.size;
  }
  const result = analyze(records, options);
  return { ...result, files: perFile, records: records.length };
}

/** Escolhe Worker ou execução direta. */
export function analyzeFiles(files, options = {}, onProgress = () => {}) {
  if (typeof Worker === 'undefined' || options.inline) return runAnalysis(files, options, onProgress);
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL('./worker.js', import.meta.url), { type: 'module' });
    worker.onmessage = ({ data }) => {
      if (data.type === 'progress') onProgress(data);
      else {
        worker.terminate();
        if (data.type === 'done') resolve(data.result);
        else reject(new Error(data.message));
      }
    };
    worker.onerror = (e) => {
      worker.terminate();
      reject(new Error(e.message || 'Falha no processamento em segundo plano.'));
    };
    worker.postMessage({ files, options });
  });
}
