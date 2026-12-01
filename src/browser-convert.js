import ipaddr from 'ipaddr.js';
import { parseNodes } from './nodes.js';
import { compile, resolveGroups } from './convert.js';
import { SafeError, requireSafe, upstreamURL, boundedText } from './security.js';

function isSubscriptionPlaceholder(node) {
  if (node.type !== 'ss' || (node.port !== 999 &&
      !/公告|订阅|流量|到期|重置|客服|官网|失败|不可用|套餐|剩余/.test(node.name))) {
    return false;
  }
  const host = node.server.toLowerCase().replace(/^\[|\]$/g, '');
  return /^localhost\.?$/.test(host) ||
    (ipaddr.isValid(host) && ipaddr.process(host).range() === 'loopback');
}

export async function convertInput(input, { signal, progress = () => {} } = {}) {
  const sources = [...new Set(input.urls.split(/\r?\n/).map(line => line.trim()).filter(Boolean))];
  requireSafe(sources.length <= 5, 'TOO_MANY_URLS');
  requireSafe(['insecure', 'preserve', 'verify'].includes(input.tls), 'INVALID_CONFIG');
  requireSafe(sources.length || input.documents.some(text => text.trim()) || input.manual.trim(), 'EMPTY');
  const options = {
    allowInsecureTLS: input.tls !== 'verify',
    disableCertificateVerification: input.tls === 'insecure',
    enforceTLSVerification: input.tls === 'verify',
  };
  const parse = text => {
    requireSafe(!/^\s*(?:<!doctype\s+html|<html|<head|<body)/i.test(text), 'SUBSCRIPTION_IS_WEBPAGE');
    return parseNodes(text, options);
  };
  const fetched = await Promise.all(sources.map(async (source, index) => {
    try {
      let host;
      try { host = new URL(source).hostname.toLowerCase(); }
      catch { throw new SafeError('UPSTREAM_URL_INVALID'); }
      const url = upstreamURL(source, [host]);
      requireSafe(!/\.(?:localhost|local|internal|test|invalid|example|onion|home|lan)$/i.test(url.hostname), 'UPSTREAM_HOST_DENIED');
      progress('正在读取订阅链接');
      const response = await fetch(url, { signal, mode: 'cors', credentials: 'omit', redirect: 'error', cache: 'no-store', referrerPolicy: 'no-referrer' });
      return parse(await boundedText(response));
    } catch (error) {
      if (error instanceof SafeError) {
        error.source = index + 1;
        throw error;
      }
      if (signal?.aborted) throw new SafeError('TIMEOUT');
      const failure = new SafeError('UPSTREAM_UNAVAILABLE');
      failure.source = index + 1;
      throw failure;
    }
  }));
  progress('正在检查节点和分流规则');
  const imported = [...fetched.flat(), ...input.documents.flatMap(parse)];
  const usable = imported.filter(node => !isSubscriptionPlaceholder(node));
  const skippedPlaceholders = imported.length - usable.length;
  const nodes = [...usable, ...parse(input.manual)];
  requireSafe(nodes.length, skippedPlaceholders ? 'SUBSCRIPTION_PLACEHOLDERS' : 'NO_NODES');
  const plan = resolveGroups(nodes);
  progress('正在生成配置文件');
  const mihomo = compile(nodes, 'mihomo', plan);
  const singbox = compile(nodes, 'sing-box', plan);
  return {
    mihomo: mihomo.body,
    singbox: singbox.body,
    nodes: mihomo.summary.nodes,
    rules: mihomo.summary.rules,
    skippedPlaceholders,
    missingGroups: mihomo.summary.missingGroups,
  };
}
