import { runAnalysis } from './engine.js';

self.onmessage = async ({ data }) => {
  try {
    let last = 0;
    const result = await runAnalysis(data.files, data.options, (p) => {
      const now = Date.now();
      if (now - last > 120) {
        last = now;
        self.postMessage({ type: 'progress', ...p });
      }
    });
    self.postMessage({ type: 'done', result });
  } catch (err) {
    self.postMessage({ type: 'error', message: err.message });
  }
};
