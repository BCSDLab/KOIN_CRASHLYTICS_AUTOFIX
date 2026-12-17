import { isAbsolute, join } from 'node:path';
import { pathToFileURL } from 'node:url';

const MAX_REQUEST_BYTES = 3_000_000;

async function readRequest() {
  const chunks = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    size += chunk.length;
    if (size > MAX_REQUEST_BYTES) throw new Error('Request exceeds byte limit');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks, size).toString('utf8'));
}

async function applyPatch(checkout) {
  if (!checkout || !isAbsolute(checkout)) return { error: 'unavailable' };
  let sourceTools;
  try {
    ({ sourceTools } = await import(pathToFileURL(join(checkout, 'packages/autofix/src/executor-model.mjs')).href));
  } catch {
    return { error: 'unavailable' };
  }
  try {
    const { path, name, args } = await readRequest();
    if (name !== 'Edit' && name !== 'Write') return { error: 'rejected' };
    const scope = {
      mode: 'android',
      readable: () => false,
      writable: (candidate) =>
        candidate === path && candidate.split('/').includes('src') && /\.(?:kt|java)$/.test(candidate),
    };
    await sourceTools(process.cwd(), scope, new Set()).apply(name, args);
    return { ok: true };
  } catch (error) {
    if (error?.message === 'Edit old text must occur exactly once') return { error: 'match' };
    if (error?.message === 'Source edit exceeds text limit') return { error: 'size' };
    return { error: 'rejected' };
  }
}

process.stdout.write(JSON.stringify(await applyPatch(process.argv[2])));
