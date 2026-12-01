import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import { parse } from 'yaml';

await build({
  stdin: {
    contents: "export { convertInput } from './src/browser-convert.js'; export { policy, routeRule } from './src/convert.js';",
    resolveDir: process.cwd(),
  },
  bundle: true, packages: 'external', platform: 'node', format: 'esm',
  outfile: 'node_modules/.subscription-tests.mjs',
});
const { convertInput, policy, routeRule } = await import(pathToFileURL('node_modules/.subscription-tests.mjs'));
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
const providerNames = ['private_domain', 'geolocation-!cn', 'cn_domain', 'cn_ip'];
assert.deepEqual(Object.keys(yaml['rule-providers']), providerNames);
assert.deepEqual(sing.route.rule_set.map(set => set.tag), providerNames);
for (const name of providerNames) {
  const provider = yaml['rule-providers'][name];
  const set = sing.route.rule_set.find(entry => entry.tag === name);
  assert.equal(provider.type, 'http');
  assert.equal(provider.proxy, 'My Proxy');
  assert.equal(provider.url, 'https://route-workbench.github.io/sub/rule-sets/' + name + '.list');
  assert.ok(!Object.hasOwn(provider, 'payload'));
  assert.ok((await fs.stat('app/web/rule-sets/' + name + '.list')).size > 0);
  assert.equal(set.type, 'remote');
  assert.equal(set.format, 'binary');
  assert.equal(set.url, 'https://route-workbench.github.io/sub/rule-sets/' + name + '.srs');
  assert.equal(set.download_detour, 'DIRECT');
  assert.ok(!Object.hasOwn(set, 'rules'));
  assert.equal((await fs.readFile('app/web/rule-sets/' + name + '.srs')).subarray(0, 3).toString(), 'SRS');
}
assert.equal(yaml['proxy-groups'].find(g => g.name === 'My Proxy').proxies[0], 'Auto Select');
assert.equal(yaml['proxy-groups'].find(g => g.name === 'Auto Select').type, 'url-test');
assert.equal(sing.outbounds.find(g => g.tag === 'My Proxy').default, 'Auto Select');
assert.equal(sing.outbounds.find(g => g.tag === 'Auto Select').type, 'urltest');
assert.equal(sing.dns.servers.find(server => server.tag === 'dns-proxy').detour, 'My Proxy');
assert.equal(sing.route.final, 'My Proxy');
assert.equal(yaml.rules.at(-1), 'MATCH,My Proxy');
assert.deepEqual(sing.route.rules.slice(0, 2), [{action:'sniff'},{protocol:'dns',action:'hijack-dns'}]);
const originalRules = policy.rules.slice(0, -1).map(routeRule);
const packedRules = sing.route.rules.slice(2);
assert.ok(packedRules.length < originalRules.length / 2);
let originalIndex = 0;
for (const rule of packedRules) {
  const matchFields = Object.keys(rule).filter(key => ['domain', 'domain_suffix', 'domain_keyword', 'ip_cidr'].includes(key));
  if (!matchFields.length) {
    assert.deepEqual(rule, originalRules[originalIndex++]);
    continue;
  }
  const count = matchFields.reduce((sum, key) => sum + rule[key].length, 0);
  const originalSlice = originalRules.slice(originalIndex, originalIndex + count);
  const fields = {};
  for (const item of originalSlice) {
    assert.equal(item.action, rule.action);
    assert.equal(item.outbound, rule.outbound);
    const match = Object.keys(item)[0];
    (fields[match] ??= []).push(...item[match]);
  }
  assert.deepEqual(fields, Object.fromEntries(matchFields.map(key => [key, rule[key]])));
  originalIndex += count;
}
assert.equal(originalIndex, originalRules.length);
for (const config of [output.mihomo, output.singbox]) {
  assert.doesNotMatch(config, /Nachoneko|♻️ 自动选择/);
  assert.ok(Buffer.byteLength(config) < 64 * 1024);
}
const groups = ['Trading212', 'Spotify', 'AI', 'Telegram', 'Financial'].map(name => name + ' Select');
for (const group of groups) {
  assert.ok(yaml['proxy-groups'].find(g => g.name === group).proxies.includes('My Proxy'));
  assert.ok(sing.outbounds.find(g => g.tag === group).outbounds.includes('My Proxy'));
}
const explicit = [
  ['copilot.microsoft.com', 'AI Select'],
  ['copilot.cloud.microsoft', 'AI Select'],
  ['bing.com', 'My Proxy'],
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
  assert.ok(mihomoSelect.proxies.includes('My Proxy'));
  assert.ok(singboxSelect.outbounds.includes('My Proxy'));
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
