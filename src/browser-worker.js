import { convertInput } from './browser-convert.js';
import { SafeError } from './security.js';

self.onmessage = async ({ data }) => {
  const controller = new AbortController();
  const deadline = setTimeout(() => controller.abort(), 18000);
  try {
    const result = await convertInput(data, {
      signal: controller.signal,
      progress: text => self.postMessage({ progress: text }),
    });
    self.postMessage(result);
  } catch (error) {
    self.postMessage(error instanceof SafeError
      ? { error: error.code, source: error.source, fields: error.fields, missingGroups: error.missingGroups }
      : { error: 'CONVERSION_FAILED' });
  } finally {
    clearTimeout(deadline);
  }
};
