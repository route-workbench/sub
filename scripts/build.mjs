import fs from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { build } from 'esbuild';

const meta = JSON.parse(await fs.readFile('rules/provider-meta.json', 'utf8'));
const assetDir = 'app/web/rule-sets';
const singBox = process.env.SING_BOX_BIN || 'sing-box';
await fs.mkdir(assetDir, { recursive: true });
const providers = await Promise.all(Object.entries(meta.sources).map(async ([name, source]) => {
  const response = await fetch(source.url, { redirect: 'error', signal: AbortSignal.timeout(45000) });
  if (!response.ok) throw new Error('Rule snapshot download failed: ' + name);
  const data = Buffer.from(await response.arrayBuffer());
  if (createHash('sha256').update(data).digest('hex') !== source.sha256) {
    throw new Error('Rule snapshot checksum mismatch: ' + name);
  }
  const classical = [], rule = {};
  function add(key, value) { (rule[key] ??= []).push(value); }
  for (const line of data.toString('utf8').split(/\r?\n/)) {
    const value = line.trim();
    if (!value || value.startsWith('#')) continue;
    if (name === 'cn_ip') {
      add('ip_cidr', value);
      classical.push((value.includes(':') ? 'IP-CIDR6' : 'IP-CIDR') + ',' + value + ',no-resolve');
    } else if (value.startsWith('+.')) {
      add('domain_suffix', value.slice(2));
      classical.push('DOMAIN-SUFFIX,' + value.slice(2));
    } else if (value.includes('*')) {
      const escaped = value.split('*').map(part =>
        [...part].map(char => '.*+?^${}()|[]\\'.includes(char) ? '\\' + char : char).join(''),
      );
      const regex = '^' + escaped.join('.*') + '$';
      add('domain_regex', regex);
      classical.push('DOMAIN-REGEX,' + regex);
    } else {
      add('domain', value);
      classical.push('DOMAIN,' + value);
    }
  }
  if (classical.length !== meta.counts[name]) throw new Error('Unexpected rule count: ' + name);
  return { name, rule, classical };
}));
for (const { name, rule, classical } of providers) {
  const basename = assetDir + '/' + name;
  const source = basename + '.json';
  await fs.writeFile(basename + '.list', classical.join('\n') + '\n');
  await fs.writeFile(source, JSON.stringify({ version: 1, rules: [rule] }));
  try {
    execFileSync(singBox, ['rule-set', 'compile', source, '-o', basename + '.srs'], { stdio: 'inherit' });
  } finally {
    await fs.unlink(source);
  }
}
await build({
  entryPoints: ['src/browser-worker.js'],
  outfile: 'app/web/converter-worker.js',
  platform: 'browser',
  target: ['safari16', 'chrome105'],
  bundle: true,
  minify: true,
});

const archive = resolve('app/web/windows-compatibility.zip');
const staging = await fs.mkdtemp(join(tmpdir(), 'subscription-companion-'));
const launcher = 'Start-Compatibility.cmd';
const program = 'subscription-companion.cjs';
try {
  await build({
    entryPoints:['src/compatibility-companion.js'],
    outfile:join(staging, program),
    platform:'node', target:'node22', format:'cjs',
    bundle:true, minify:true,
  });
  await fs.writeFile(join(staging, launcher), [
    '@echo off',
    'where node.exe >nul 2>nul',
    'if errorlevel 1 (',
    '  echo Node.js 22 or later is required.',
    '  pause',
    '  exit /b 1',
    ')',
    'node "%~dp0subscription-companion.cjs" %*',
    'if errorlevel 1 pause',
    '',
  ].join('\r\n'));
  await fs.rm(archive, {force:true});
  if (process.platform === 'win32') {
    execFileSync('tar.exe', ['-a','-cf',archive,'-C',staging,launcher,program]);
  } else {
    execFileSync('zip', ['-q',archive,launcher,program], {cwd:staging});
  }
} finally {
  for (const file of [launcher, program]) await fs.rm(join(staging, file), {force:true});
  await fs.rmdir(staging);
}
