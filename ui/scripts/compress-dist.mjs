// Precompresses built assets (.js/.css/.wasm) into .br/.gz siblings so
// the embedded Go server can negotiate encoding with zero per-request CPU.
import { brotliCompressSync, gzipSync, constants } from 'node:zlib';
import { readFileSync, writeFileSync, readdirSync } from 'node:fs';
import { join, extname } from 'node:path';

const distDir = process.argv[2] ?? 'dist';
const assetsDir = join(distDir, 'assets');
const extensions = new Set(['.js', '.css', '.wasm']);
const minBytes = 10 * 1024;

let count = 0;
for (const entry of readdirSync(assetsDir, { withFileTypes: true })) {
  if (!entry.isFile() || !extensions.has(extname(entry.name))) continue;
  const filePath = join(assetsDir, entry.name);
  const data = readFileSync(filePath);
  if (data.length < minBytes) continue;
  const quality = extname(entry.name) === '.wasm' ? 6 : 11;
  writeFileSync(
    `${filePath}.br`,
    brotliCompressSync(data, { params: { [constants.BROTLI_PARAM_QUALITY]: quality } }),
  );
  writeFileSync(`${filePath}.gz`, gzipSync(data, { level: 9 }));
  count += 1;
}
console.log(`compressed ${count} assets in ${assetsDir}`);
