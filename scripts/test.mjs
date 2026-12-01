import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import { parse } from 'yaml';

const bundle = await build({
  stdin: {
    contents: "export { convertInput } from './src/browser-convert.js';",
    resolveDir: process.cwd(),
  },
  bundle: true, packages: 'external', platform: 'node', format: 'esm',
  outfile: 'node_modules/.subscription-tests.mjs', loader: { '.txt': 'text' },
});
const { convertInput } = await import(pathToFileURL('node_modules/.subscription-tests.mjs'));
const input = {
  urls: '', manual: '', tls: 'insecure',
  documents: ['德国 DE', '香港 HK', '美国 US', '日本 JP', '新加坡 SG'].map(name =>
    'vless://00000000-0000-4000-8000-000000000001@node.example.net:443?security=tls#' +
    encodeURIComponent(name),
  ),
};
const output = await convertInput(input);
const yaml = parse(output.mihomo);
const sing = JSON.parse(output.singbox);
const groups = ['Trading212', 'Spotify', 'AI', 'Telegram', 'Financial'].map(name => name + ' Select');
for (const group of groups) {
  assert.ok(yaml['proxy-groups'].find(g => g.name === group).proxies.includes('喵喵 - Nachoneko'));
  assert.ok(sing.outbounds.find(g => g.tag === group).outbounds.includes('喵喵 - Nachoneko'));
}
const explicit = [
  ['copilot.microsoft.com', 'AI Select'],
  ['copilot.cloud.microsoft', 'AI Select'],
  ['bing.com', '喵喵 - Nachoneko'],
];
for (const [domain, group] of explicit) {
  const index = yaml.rules.indexOf('DOMAIN-SUFFIX,' + domain + ',' + group);
  assert.ok(index >= 0 && index < yaml.rules.indexOf('DOMAIN-SUFFIX,microsoft.com,DIRECT'));
  assert.ok(sing.route.rules.some(r => r.domain_suffix?.includes(domain) && r.outbound === group));
}
assert.equal(output.nodes, 5);
assert.equal(output.rules, 259);
assert.ok(yaml.proxies.every(node => node['skip-cert-verify'] === true));
await assert.rejects(convertInput({ ...input, documents: input.documents.slice(1) }), {
  code: 'GROUP_HAS_NO_ELIGIBLE_NODES',
  missingGroups: ['Trading212 Auto'],
});
await assert.rejects(convertInput({ ...input, documents: [input.documents[3]] }), {
  code: 'GROUP_HAS_NO_ELIGIBLE_NODES',
  missingGroups: ['Trading212 Auto', 'Financial Auto'],
});
if (process.env.SUB_VALIDATION_DIR) {
  await fs.mkdir(process.env.SUB_VALIDATION_DIR, { recursive: true });
  await fs.writeFile(process.env.SUB_VALIDATION_DIR + '/mihomo.yaml', output.mihomo);
  await fs.writeFile(process.env.SUB_VALIDATION_DIR + '/sing-box.json', output.singbox);
}
console.log('Verified both formats, selection groups, TLS compatibility and Copilot/Bing precedence.');
