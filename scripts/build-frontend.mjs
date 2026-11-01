import { build } from 'esbuild';
import { createHash } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';
import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';

const lockHash = createHash('sha256').update(readFileSync('package-lock.json')).digest('hex');
const result = await build({
  entryPoints: ['frontend/vendor-entry.js'],
  bundle: true, format: 'esm', target: 'es2022', minify: true,
  legalComments: 'eof', metafile: true,
  banner: { js: `/* ReconAI graph dependencies; package-lock.json SHA256 ${lockHash} */` },
  outfile: 'web/static/vendor/graphs.js',
});

// Preserve the licenses of every package actually included in the bundle.
const notices = new Map();
for (const input of Object.keys(result.metafile.inputs)) {
  if (!input.startsWith('node_modules/')) continue;
  let directory = dirname(resolve(input));
  let metadata;
  for (;;) {
    const packageFile = join(directory, 'package.json');
    metadata = existsSync(packageFile) ? JSON.parse(readFileSync(packageFile, 'utf8')) : null;
    if (metadata?.name && metadata?.version) break;
    const parent = dirname(directory);
    if (parent === directory) throw new Error(`No package metadata for ${input}`);
    directory = parent;
  }
  const key = `${metadata.name}@${metadata.version}`;
  if (notices.has(key)) continue;
  const files = readdirSync(directory).filter(name => /^(licen[cs]e|copying)(\.|$)/i.test(name));
  const fallback = join('frontend', 'licenses', `${metadata.name.replaceAll('/', '_')}-${metadata.version}.txt`);
  if (!files.length && !existsSync(fallback)) throw new Error(`Missing redistribution license for ${key}`);
  notices.set(key, `${key} (${metadata.license || 'see license below'})\n\n` +
    (files.length ? files.sort().map(name => readFileSync(join(directory, name), 'utf8').replace(/\r\n/g, '\n')).join('\n')
      : readFileSync(fallback, 'utf8').replace(/\r\n/g, '\n')));
}
writeFileSync('web/static/vendor/NOTICES.txt', [...notices].sort(([a], [b]) => a.localeCompare(b, 'en'))
  .map(([, value]) => value.trim()).join('\n\n' + '='.repeat(72) + '\n\n') + '\n');
console.log(`Built offline graph bundle with ${notices.size} package license notices.`);
