import policy from '../rules/policy.json' with { type:'json' };
import providers from '../rules/provider-meta.json' with { type:'json' };
import { requireSafe, SafeError } from './security.js';
import { singNode } from './nodes.js';
import { stringify } from 'yaml';
export { policy, providers };
export const mainProxy = 'My Proxy';
const automaticProxy = 'Auto Select';
const ruleSetBase = 'https://route-workbench.github.io/sub/rule-sets/';
const ruleSetTags = Object.keys(providers.sources);
export function matcher(s) {
  if(!s)return null;const insensitive=s.startsWith('(?i)');
  try{return new RegExp(insensitive?s.slice(4):s,insensitive?'i':'');}catch{throw new SafeError('POLICY_REGEX_INVALID');}
}
export function resolveGroups(nodes, sourceNames = {}, model = policy) {
  const reserved = new Set(['DIRECT', 'REJECT', ...model.groups.map(group => group.name)]);
  for (const node of nodes) {
    requireSafe(!reserved.has(node.name), 'NODE_NAME_COLLISION');
    reserved.add(node.name);
  }
  for (const name of ['GLOBAL', 'PASS', 'COMPATIBLE', 'REJECT-DROP']) reserved.add(name);
  const reserve = name => {
    if (typeof name !== 'string' || !name || name.trim() !== name || name.length > 200 ||
        /[,\x00-\x1f\x7f]/.test(name) || reserved.has(name)) return undefined;
    reserved.add(name);
    return name;
  };
  const fallback = name => {
    let available = reserve(name);
    for (let i = 2; !available; i++) available = reserve(`${name} (${i})`);
    return available;
  };
  const sourceMain = reserve(sourceNames.main);
  const sourceAuto = reserve(sourceNames.auto);
  const main = sourceMain ?? fallback(mainProxy);
  const auto = sourceAuto ?? fallback(automaticProxy);
  const specs = [
    {name:main,type:'select',proxies:[auto],'include-all':true,'default-selected':auto},
    {name:auto,type:'url-test','include-all':true,url:'https://www.gstatic.com/generate_204',interval:3600,tolerance:50,lazy:false},
    ...model.groups,
  ];
  requireSafe(nodes.length>0 && nodes.length<=2000,'NODE_COUNT_INVALID');
  const groups = specs.map(g=>{
    const include=matcher(g.filter),exclude=matcher(g['exclude-filter']);
    const candidates=g['include-all']?nodes.filter(n=>(!include||include.test(n.name))&&(!exclude||!exclude.test(n.name))&&!(g['exclude-type']||'').split('|').includes(n.type)).map(n=>n.name):[];
    const followMain = g.type === 'select' && g.name !== main ? [main] : [];
    const members=[...new Set([...(g.proxies||[]),...followMain,...candidates])];
    return {...g,members,eligible:candidates.length};
  });
  const missing = new Set(groups.filter(group =>
    group.type === 'url-test' && group.members.length === 0,
  ).map(group => group.name));
  const available = groups.filter(group => !missing.has(group.name)).map(group => {
    if (group.type !== 'select' || !group.members.some(name => missing.has(name))) return group;
    // Preserve explicit alternatives, but require a deliberate choice of exit.
    return {
      ...group,
      members: ['REJECT', ...group.members.filter(name => !missing.has(name) && name !== 'REJECT')],
      'default-selected': 'REJECT',
    };
  });
  requireSafe(available.every(group => group.members.length > 0), 'GROUP_HAS_NO_ELIGIBLE_NODES');
  return { groups: available, missingGroups: [...missing], main, auto };
}
export function routeRule(s) {
  if(s==='AND,((DST-PORT,443),(NETWORK,UDP)),REJECT')return {type:'logical',mode:'and',rules:[{port:443},{network:'udp'}],action:'reject'};
  const [type,value,target,...rest]=s.split(',');
  const action=t=>t==='REJECT'?{action:'reject'}:{action:'route',outbound:t};
  if(type==='MATCH')return {...action(value)};
  const f={'DOMAIN':'domain','DOMAIN-SUFFIX':'domain_suffix','DOMAIN-KEYWORD':'domain_keyword','IP-CIDR':'ip_cidr','IP-CIDR6':'ip_cidr','RULE-SET':'rule_set'}[type];
  requireSafe(f&&target&&rest.every(x=>x==='no-resolve'),'UNSUPPORTED_RULE');
  return {[f]:[value],...action(target)};
}

const domainFields = new Set(['domain', 'domain_suffix', 'domain_keyword']);

export function compactRouteRules(rules) {
  const result = [];
  let previousFamily;
  for (const rule of rules) {
    const field = Object.keys(rule)[0];
    const family = domainFields.has(field) ? 'domain' : field === 'ip_cidr' ? 'ip' : undefined;
    const previous = result.at(-1);
    // Domain match fields are ORed by sing-box. Merge only adjacent entries
    // with the same action and outbound. Keep rule-set and logical boundaries.
    if (family && family === previousFamily &&
        previous.action === rule.action && previous.outbound === rule.outbound) {
      (previous[field] ??= []).push(...rule[field]);
    } else {
      result.push(family ? { ...rule, [field]: [...rule[field]] } : rule);
    }
    previousFamily = family;
  }
  return result;
}

const singRouteRules = compactRouteRules(
  policy.rules.filter(rule => !rule.startsWith('MATCH,')).map(routeRule),
);

export function singbox(nodes,{groups,main}=resolveGroups(nodes)) {
  const outbounds=groups.map(g=>g.type==='select'?{type:'selector',tag:g.name,outbounds:g.members,default:g['default-selected']||g.members[0]}:{type:'urltest',tag:g.name,outbounds:g.members,url:g.url,interval:g.interval+'s',tolerance:g.tolerance,idle_timeout:'8760h'});
  const reject = groups.some(group => group.members.includes('REJECT'))
    ? [{type:'block',tag:'REJECT'}]
    : [];
  return {
    log:{disabled:true},
    dns:{servers:[{type:'https',tag:'dns-direct',server:'223.5.5.5',server_port:443,path:'/dns-query',tls:{enabled:true,server_name:'dns.alidns.com'}},{type:'https',tag:'dns-proxy',server:'1.1.1.1',server_port:443,path:'/dns-query',detour:main,tls:{enabled:true,server_name:'cloudflare-dns.com'}}],rules:[{rule_set:['private_domain','cn_domain'],action:'route',server:'dns-direct'}],final:'dns-proxy'},
    inbounds:[{type:'tun',tag:'tun-in',address:['172.19.0.1/30','fdfe:dcba:9876::1/126'],auto_route:true,strict_route:true}],
    outbounds:[...outbounds,...nodes.map(singNode),{type:'direct',tag:'DIRECT'},...reject],
    // An explicit HTTP client without a detour dials directly.
    http_clients:[{tag:'rule-download'}],
    route:{auto_detect_interface:true,default_domain_resolver:{server:'dns-direct',strategy:'prefer_ipv4'},
      // These two technical actions do not change the attachment's routing order.
      rules:[{action:'sniff'},{protocol:'dns',action:'hijack-dns'},
        ...singRouteRules.map(rule => rule.outbound === mainProxy ? {...rule, outbound:main} : rule)],
      default_http_client:'rule-download',
      rule_set:[{type:'remote',tag:ruleSetTags,url:ruleSetBase+'{tag}.srs'}],
      final:main}
  };
}
export function mihomo(nodes,{groups,main}=resolveGroups(nodes)) {
  const config={'mixed-port':7890,'allow-lan':false,'bind-address':'127.0.0.1',mode:'rule','log-level':'silent',ipv6:true,
    dns:{enable:true,'listen':'127.0.0.1:1053','enhanced-mode':'redir-host','respect-rules':true,'default-nameserver':['223.5.5.5'],'proxy-server-nameserver':['https://dns.alidns.com/dns-query'],nameserver:['https://cloudflare-dns.com/dns-query'],'nameserver-policy':{'rule-set:private_domain,cn_domain':['https://dns.alidns.com/dns-query']}},
    profile:{'store-selected':false,'store-fake-ip':false},
    proxies:nodes,
    'proxy-groups':groups.map(g=>{const p={name:g.name,type:g.type,proxies:[...g.members]};if(g.type==='url-test')for(const k of ['url','interval','tolerance','lazy','expected-status'])if(g[k]!==undefined)p[k]=g[k];if(g['default-selected'])p.proxies=[g['default-selected'],...p.proxies.filter(x=>x!==g['default-selected'])];return p;}),
    'rule-providers':Object.fromEntries(ruleSetTags.map(tag => [tag, {
      type: 'http', behavior: 'classical', format: 'text', url: ruleSetBase + tag + '.list',
      path: './rulesets/' + tag + '.list', proxy: main, interval: 86400,
    }])),rules:policy.rules.map(rule => rule.replace(/,My Proxy(?=,no-resolve$|$)/, () => ',' + main))};
  return stringify(config,{lineWidth:0,aliasDuplicateObjects:false});
}
export function compile(nodes,format,plan=resolveGroups(nodes)) {
  requireSafe(['sing-box','mihomo'].includes(format),'FORMAT_INVALID');
  const {groups,missingGroups}=plan;
  const body=format==='sing-box'?JSON.stringify(singbox(nodes,plan),null,2)+'\n':mihomo(nodes,plan);
  return {body,summary:{nodes:nodes.length,rules:policy.rules.length,missingGroups,groups:groups.map(g=>({name:g.name,eligible:g.eligible,members:g.members.length}))}};
}
