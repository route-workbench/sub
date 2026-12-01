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
assert.deepEqual(output.missingGroups, []);
assert.ok(!sing.outbounds.some(group => group.type === 'block'));

const limited = await convertInput({ ...input, documents: [input.documents[3]] });
assert.deepEqual(limited.missingGroups, ['Trading212 Auto', 'Financial Auto']);
const limitedMihomo = parse(limited.mihomo);
const limitedSingbox = JSON.parse(limited.singbox);
for (const automatic of limited.missingGroups) {
  const select = automatic.replace(' Auto', ' Select');
  const mihomoSelect = limitedMihomo['proxy-groups'].find(group => group.name === select);
  const singboxSelect = limitedSingbox.outbounds.find(group => group.tag === select);
  assert.ok(!limitedMihomo['proxy-groups'].some(group => group.name === automatic));
  assert.ok(!limitedSingbox.outbounds.some(group => group.tag === automatic));
  assert.ok(!mihomoSelect.proxies.includes(automatic));
  assert.ok(!singboxSelect.outbounds.includes(automatic));
  assert.equal(mihomoSelect.proxies[0], 'REJECT');
  assert.equal(singboxSelect.default, 'REJECT');
  assert.ok(mihomoSelect.proxies.includes('喵喵 - Nachoneko'));
  assert.ok(singboxSelect.outbounds.includes('喵喵 - Nachoneko'));
}
assert.deepEqual(limitedSingbox.outbounds.find(group => group.tag === 'REJECT'), {type:'block',tag:'REJECT'});
assert.ok(limitedMihomo['proxy-groups'].find(group => group.name === 'Financial Select').proxies.includes('DIRECT'));
assert.deepEqual(limitedMihomo.rules, yaml.rules);
assert.deepEqual(limitedSingbox.route.rules, sing.route.rules);
assert.ok(limitedSingbox.outbounds.some(group => group.type === 'urltest' && group.tag === 'AI Auto'));

const cdn = await convertInput({ ...input, documents: [input.documents[3] + '%20CDN'] });
assert.equal(cdn.missingGroups.length, 5);
assert.equal(cdn.nodes, 1);
if (process.env.SUB_VALIDATION_DIR) {
  await fs.mkdir(process.env.SUB_VALIDATION_DIR, { recursive: true });
  await fs.writeFile(process.env.SUB_VALIDATION_DIR + '/mihomo.yaml', output.mihomo);
  await fs.writeFile(process.env.SUB_VALIDATION_DIR + '/sing-box.json', output.singbox);
  await fs.writeFile(process.env.SUB_VALIDATION_DIR + '/limited-mihomo.yaml', limited.mihomo);
  await fs.writeFile(process.env.SUB_VALIDATION_DIR + '/limited-sing-box.json', limited.singbox);
}
console.log('Verified both formats, omitted empty groups, safe select defaults and routing precedence.');
