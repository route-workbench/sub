import { parse } from 'yaml';
import { requireSafe, SafeError } from './security.js';
const types = new Set(['vless','vmess','trojan','ss','hysteria2','tuic','anytls','socks5','http']);
const uriKeys=new Set(['type','security','encryption','flow','sni','peer','fp','alpn','pbk','sid','path','host','serviceName','packetEncoding','obfs','obfs-password','insecure','allowInsecure','congestion_control','udp_relay_mode','headerType','spx','spiderX','mode','ed','eh','remark','remarks']);
// Diagnostic names are fixed vocabulary. Never echo arbitrary query keys or values.
const diagnosticKeys=new Set(['headerType','mode','spx','spiderX','extra','seed','mtu','tti','ed','eh','earlyData','maxEarlyData','earlyDataHeaderName','packet-encoding','packet_encoding','service-name','service_name','multiplex','mux','concurrency','tfo','fast-open','mptcp','allow-insecure','skip-cert-verify','remarks','remark','peerName','ech','pqv','cert','tls','ps','udp','ws-host','ws-path']);
const keys = new Set(['name','type','server','port','uuid','password','username','network','udp','packet-encoding','tls','servername','sni','client-fingerprint','skip-cert-verify','ws-opts','grpc-opts','reality-opts','flow','cipher','alterId','alpn','obfs','obfs-password','up','down','congestion-controller','udp-relay-mode','client-fingerprint']);
function decode64(s) {
  try { const v=s.replace(/-/g,'+').replace(/_/g,'/'); return new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(atob(v.padEnd(Math.ceil(v.length/4)*4,'=')),c=>c.charCodeAt(0))); }
  catch { throw new SafeError('INVALID_BASE64'); }
}
function text(v,max=4096) { requireSafe(typeof v==='string' && v.length>0 && v.length<=max && !/[\u0000-\u001f]/.test(v),'INVALID_NODE'); return v; }
export function normalize(p,options={}) {
  requireSafe(p && Object.getPrototypeOf(p) === Object.prototype && types.has(p.type), 'UNSUPPORTED_NODE');
  requireSafe(Object.keys(p).every(k => keys.has(k)), 'UNSUPPORTED_NODE_FIELD');
  text(p.name,200); text(p.server,253);
  requireSafe(!/[\s/@?#\\]/.test(p.server) && Number.isInteger(p.port) && p.port>0 && p.port<65536, 'INVALID_NODE');
  requireSafe(p['skip-cert-verify']===undefined||typeof p['skip-cert-verify']==='boolean','INVALID_NODE');
  if(p['skip-cert-verify']===true&&options.enforceTLSVerification===true){p={...p,'skip-cert-verify':false};options.onTLSHardened?.();}
  if(options.disableCertificateVerification===true&&(p.tls||['trojan','hysteria2','tuic','anytls'].includes(p.type)))p={...p,'skip-cert-verify':true};
  requireSafe(p['skip-cert-verify'] !== true||options.allowInsecureTLS===true,'INSECURE_TLS_DENIED');
  if (['vless','vmess','tuic'].includes(p.type)) requireSafe(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(p.uuid),'INVALID_UUID');
  if (['trojan','ss','hysteria2','tuic','anytls'].includes(p.type)) text(p.password);
  if (p.type === 'ss') text(p.cipher);
  requireSafe(!p.network || ['tcp','ws','grpc'].includes(p.network),'UNSUPPORTED_TRANSPORT');
  requireSafe(!p.network || p.network==='tcp' || ['vless','vmess','trojan'].includes(p.type),'UNSUPPORTED_TRANSPORT');
  if(p.type==='hysteria2') for(const k of ['up','down']) if(p[k]!==undefined) requireSafe(Number.isFinite(Number(p[k]))&&Number(p[k])>0,'INVALID_BANDWIDTH');
  requireSafe(!p['packet-encoding'] || ['xudp','packetaddr'].includes(p['packet-encoding']),'UNSUPPORTED_PACKET_ENCODING');
  if (p['ws-opts']) {
    requireSafe(Object.keys(p['ws-opts']).every(k=>['path','headers','max-early-data','early-data-header-name'].includes(k)), 'UNSUPPORTED_TRANSPORT_FIELD');
    if (p['ws-opts'].headers) requireSafe(Object.entries(p['ws-opts'].headers).every(([k,v])=>/^[A-Za-z0-9-]+$/.test(k) && typeof v==='string' && !/[\r\n]/.test(v)),'INVALID_HEADER');
  }
  if(p['grpc-opts']) requireSafe(Object.keys(p['grpc-opts']).every(k=>k==='grpc-service-name'),'UNSUPPORTED_TRANSPORT_FIELD');
  if(p['reality-opts']) requireSafe(Object.keys(p['reality-opts']).every(k=>['public-key','short-id'].includes(k)) && p.tls===true,'INVALID_REALITY');
  if(p.alpn) requireSafe(Array.isArray(p.alpn)&&p.alpn.every(v=>typeof v==='string'),'INVALID_ALPN');
  if(p.type==='vless'&&p.flow) requireSafe(p.flow==='xtls-rprx-vision','UNSUPPORTED_FLOW');
  return structuredClone(p);
}
function fromSing(p,options) {
  const allow = new Set(['type','tag','server','server_port','uuid','password','username','method','security','alter_id','flow','packet_encoding','tls','transport','version','obfs','up_mbps','down_mbps','congestion_control','udp_relay_mode']);
  requireSafe(Object.keys(p).every(k=>allow.has(k)), 'UNSUPPORTED_NODE_FIELD');
  const n={name:p.tag,type:{shadowsocks:'ss',socks:'socks5'}[p.type]||p.type,server:p.server,port:p.server_port};
  for(const [a,b] of Object.entries({uuid:'uuid',password:'password',username:'username',method:'cipher',security:'cipher',alter_id:'alterId',flow:'flow',packet_encoding:'packet-encoding',up_mbps:'up',down_mbps:'down',congestion_control:'congestion-controller',udp_relay_mode:'udp-relay-mode'})) if(p[a]!==undefined) n[b]=p[a];
  if(p.tls) {
    requireSafe(Object.keys(p.tls).every(k=>['enabled','server_name','insecure','alpn','utls','reality'].includes(k)),'UNSUPPORTED_TLS_FIELD');
    n.tls=p.tls.enabled; n['skip-cert-verify']=p.tls.insecure||false;
    if(p.tls.server_name)n.servername=p.tls.server_name;
    if(p.tls.alpn)n.alpn=p.tls.alpn;
    if(p.tls.utls) {requireSafe(p.tls.utls.enabled===true&&Object.keys(p.tls.utls).every(k=>['enabled','fingerprint'].includes(k)),'UNSUPPORTED_TLS_FIELD');n['client-fingerprint']=p.tls.utls.fingerprint;}
    if(p.tls.reality) {requireSafe(p.tls.reality.enabled===true&&Object.keys(p.tls.reality).every(k=>['enabled','public_key','short_id'].includes(k)),'UNSUPPORTED_TLS_FIELD');n['reality-opts']={'public-key':p.tls.reality.public_key,'short-id':p.tls.reality.short_id};}
  }
  if(p.transport) {
    const t=p.transport; n.network=t.type;
    requireSafe(['ws','grpc'].includes(t.type),'UNSUPPORTED_TRANSPORT');
    requireSafe(Object.keys(t).every(k=>(t.type==='ws'?['type','path','headers','max_early_data','early_data_header_name']:['type','service_name']).includes(k)),'UNSUPPORTED_TRANSPORT_FIELD');
    if(t.type==='ws') n['ws-opts']={path:t.path||'/',...(t.headers?{headers:t.headers}:{}),...(t.max_early_data?{'max-early-data':t.max_early_data}:{}),...(t.early_data_header_name?{'early-data-header-name':t.early_data_header_name}:{})};
    else n['grpc-opts']={'grpc-service-name':t.service_name||''};
  }
  if(p.obfs)n.obfs=p.obfs.type,n['obfs-password']=p.obfs.password;
  return normalize(n,options);
}
function uri(line,options={}) {
  if(line.startsWith('vmess://')) {
    const p=JSON.parse(decode64(line.slice(8)));
    requireSafe(!p.scy || typeof p.scy==='string','INVALID_NODE');
    const n={name:p.ps||'VMess',type:'vmess',server:p.add,port:Number(p.port),uuid:p.id,alterId:Number(p.aid||0),cipher:p.scy||'auto',network:p.net||'tcp',tls:p.tls==='tls'};
    if(p.sni)n.servername=p.sni;if(p.fp)n['client-fingerprint']=p.fp;
    if(p.allowInsecure!==undefined)n['skip-cert-verify']=[true,1,'1','true'].includes(p.allowInsecure);
    if(n.network==='ws')n['ws-opts']={path:p.path||'/',headers:{Host:p.host||p.add}};
    if(n.network==='grpc')n['grpc-opts']={'grpc-service-name':p.path||''};
    return normalize(n,options);
  }
  if(line.startsWith('ss://')) {
    let tail=line.slice(5); if(!tail.includes('@')) {const [a,b]=tail.split('#');tail=decode64(a)+(b?'#'+b:'');}
    const u=new URL('ss://'+tail);requireSafe(!u.search,'UNSUPPORTED_SS_PLUGIN');
    const auth=u.password?decodeURIComponent(u.username)+':'+decodeURIComponent(u.password):decode64(decodeURIComponent(u.username));
    const at=auth.indexOf(':');requireSafe(at>0,'INVALID_NODE');
    return normalize({name:decodeURIComponent(u.hash.slice(1))||'SS',type:'ss',server:u.hostname,port:Number(u.port),cipher:auth.slice(0,at),password:auth.slice(at+1)},options);
  }
  const u=new URL(line); const t={vless:'vless',trojan:'trojan',hy2:'hysteria2',hysteria2:'hysteria2',tuic:'tuic',anytls:'anytls'}[u.protocol.slice(0,-1)];
  requireSafe(t,'UNSUPPORTED_URI');const q=u.searchParams;
  for(const [alias,target]of Object.entries({'packet-encoding':'packetEncoding',packet_encoding:'packetEncoding','service-name':'serviceName',service_name:'serviceName','allow-insecure':'allowInsecure','skip-cert-verify':'allowInsecure'}))if(q.has(alias)){
    requireSafe(!q.has(target)||q.get(target)===q.get(alias),'AMBIGUOUS_URI_FIELD');q.set(target,q.get(alias));q.delete(alias);
  }
  requireSafe([...q.keys()].every(k=>uriKeys.has(k)),'UNSUPPORTED_URI_FIELD');
  const insecureRequested=['insecure','allowInsecure'].some(k=>['1','true'].includes((q.get(k)||'').toLowerCase()));
  if(insecureRequested)requireSafe(options.enforceTLSVerification===true||options.allowInsecureTLS===true,'INSECURE_TLS_DENIED');
  requireSafe(!q.has('security')||['tls','reality','none'].includes(q.get('security')),'UNSUPPORTED_TLS');
  requireSafe(!q.has('encryption')||q.get('encryption')==='none','UNSUPPORTED_ENCRYPTION');
  const n={name:decodeURIComponent(u.hash.slice(1))||q.get('remarks')||q.get('remark')||t,type:t,server:u.hostname.replace(/^\[|\]$/g,''),port:Number(u.port||443),'skip-cert-verify':insecureRequested};
  if(['vless','tuic'].includes(t))n.uuid=decodeURIComponent(u.username);else n.password=decodeURIComponent(u.username);
  if(t==='tuic')n.password=decodeURIComponent(u.password);
  n.tls=q.get('security')!=='none'&&(t!=='vless'||['tls','reality'].includes(q.get('security')));
  for(const [a,b]of Object.entries({flow:'flow',sni:'servername',peer:'sni',fp:'client-fingerprint',packetEncoding:'packet-encoding',obfs:'obfs','obfs-password':'obfs-password',congestion_control:'congestion-controller',udp_relay_mode:'udp-relay-mode'}))if(q.has(a))n[b]=q.get(a);
  if(q.has('alpn'))n.alpn=q.get('alpn').split(',');n.network=q.get('type')||'tcp';if(n.network==='raw')n.network='tcp';
  requireSafe(!q.has('headerType')||['','none'].includes(q.get('headerType')),'UNSUPPORTED_TRANSPORT_FIELD');
  requireSafe(!q.has('mode')||!q.get('mode')||n.network==='grpc'&&q.get('mode')==='gun','UNSUPPORTED_TRANSPORT_FIELD');
  if(q.has('spx')||q.has('spiderX'))options.onCompatibilityNote?.('XRAY_SPIDER_PARAMETER');
  if(q.get('security')==='reality')n['reality-opts']={'public-key':q.get('pbk'),'short-id':q.get('sid')||''};
  if(n.network==='ws')n['ws-opts']={path:q.get('path')||'/',headers:{Host:q.get('host')||n.server}};
  if(q.has('ed')||q.has('eh')){
    requireSafe(n.network==='ws'&&/^\d+$/.test(q.get('ed')||'')&&Number(q.get('ed'))<=65536,'UNSUPPORTED_TRANSPORT_FIELD');
    n['ws-opts']['max-early-data']=Number(q.get('ed'));if(q.get('eh'))n['ws-opts']['early-data-header-name']=q.get('eh');
  }
  if(n.network==='grpc')n['grpc-opts']={'grpc-service-name':q.get('serviceName')||''};
  return normalize(n,options);
}
function sourceGroupNames(groups, final) {
  if (!Array.isArray(groups)) return {};
  const selectors = groups.filter(group => group?.type === 'select' || group?.type === 'selector');
  const automatic = groups.filter(group => group?.type === 'url-test' || group?.type === 'urltest');
  const name = group => group?.name ?? group?.tag;
  const members = group => {
    const list = group?.proxies ?? group?.outbounds;
    return Array.isArray(list) ? list : [];
  };
  const linkedAuto = group => automatic.find(candidate => members(group).includes(name(candidate)));
  const main = selectors.find(group => name(group) === final) ??
    selectors.find(group => linkedAuto(group)) ?? selectors[0];
  const auto = linkedAuto(main) ?? automatic[0];
  return {main:name(main), auto:name(auto)};
}

export function parseSubscription(input,options={}) {
  requireSafe(typeof input==='string'&&input.length<=16*1024*1024,'BODY_TOO_LARGE');
  requireSafe((options.nestingDepth||0)<=3,'INVALID_SUBSCRIPTION');
  let s=input.trim().replace(/^\[YAML\]\s*/i,'');if(!s)return {nodes:[]};
  if(!s.includes('://')&&!/^(\{|\[|proxies\s*:|outbounds\s*:)/.test(s)&&/^[a-zA-Z0-9+/_=\s-]+$/.test(s))s=decode64(s.replace(/\s/g,''));
  if(/^[a-z0-9]+:\/\//i.test(s)){
    const lines=s.split(/\r?\n/).map(line=>line.trim()).filter(line=>line&&!line.startsWith('#'));
    try{return {nodes:lines.map(line=>uri(line,options))};}catch(e){
      if(e instanceof SafeError&&e.code==='UNSUPPORTED_URI_FIELD'){
        const fields=new Set();
        for(const line of lines){try{for(const k of new URL(line).searchParams.keys())if(!uriKeys.has(k))fields.add(diagnosticKeys.has(k)?k:'other');}catch{}}
        e.fields=[...fields].sort();
      }
      throw e;
    }
  }
  let d;try{d=parse(s,{maxAliasCount:50,uniqueKeys:true,merge:true});}catch{throw new SafeError('INVALID_SUBSCRIPTION');}
  if(Array.isArray(d)&&d.every(n=>typeof n==='string'))return parseSubscription(d.join('\n'),{...options,nestingDepth:(options.nestingDepth||0)+1});
  if(Array.isArray(d))return {nodes:d.map(n=>normalize(n,options))};
  const proxies = Array.isArray(d?.proxies) ? d.proxies : d?.['proxies+'];
  const nodeProviders = d?.['proxy-providers'];
  const hasNodeProviders = nodeProviders && typeof nodeProviders === 'object' && Object.keys(nodeProviders).length > 0;
  if(Array.isArray(proxies) || hasNodeProviders) {
    const match = Array.isArray(d.rules) ? d.rules.findLast(rule => typeof rule === 'string' && /^MATCH\s*,/i.test(rule)) : undefined;
    return {
      nodes: Array.isArray(proxies) ? proxies.map(node => normalize(node, options)) : [],
      names: sourceGroupNames(d['proxy-groups'], match?.split(',')[1]?.trim()),
      hasNodeProviders,
    };
  }
  if(Array.isArray(d?.outbounds)) return {
    nodes: d.outbounds.filter(p=>!['selector','urltest','direct','block','dns'].includes(p.type)).map(n=>fromSing(n,options)),
    names: sourceGroupNames(d.outbounds, d.route?.final),
  };
  if(d?.data&&(typeof d.data==='string'||typeof d.data==='object'))return parseSubscription(typeof d.data==='string'?d.data:JSON.stringify(d.data),{...options,nestingDepth:(options.nestingDepth||0)+1});
  throw new SafeError('NO_NODES');
}
export function singNode(n) {
  const p={type:{ss:'shadowsocks',socks5:'socks'}[n.type]||n.type,tag:n.name,server:n.server,server_port:n.port};
  for(const[a,b]of Object.entries({uuid:'uuid',password:'password',username:'username',flow:'flow','packet-encoding':'packet_encoding','congestion-controller':'congestion_control','udp-relay-mode':'udp_relay_mode'}))if(n[a]!==undefined)p[b]=n[a];
  if(n.type==='ss')p.method=n.cipher;
  if(n.type==='vmess'){p.security=n.cipher||'auto';p.alter_id=n.alterId||0;}
  if(n.type==='socks5')p.version='5';
  if(n.type==='hysteria2') {
    if(n.obfs){requireSafe(n.obfs==='salamander','UNSUPPORTED_OBFS');p.obfs={type:n.obfs,password:n['obfs-password']};}
    if(n.up)p.up_mbps=Number(n.up);if(n.down)p.down_mbps=Number(n.down);
  }
  if(n.tls || ['trojan','hysteria2','tuic','anytls'].includes(n.type)) {
    p.tls={enabled:true,server_name:n.servername||n.sni||n.server,insecure:n['skip-cert-verify']===true};
    if(n.alpn)p.tls.alpn=n.alpn;
    if(n['client-fingerprint'])p.tls.utls={enabled:true,fingerprint:n['client-fingerprint']};
    if(n['reality-opts'])p.tls.reality={enabled:true,public_key:n['reality-opts']['public-key'],short_id:n['reality-opts']['short-id']};
  }
  if(n.network==='ws') {
    const w=n['ws-opts']||{};p.transport={type:'ws',path:w.path||'/'};
    if(w.headers)p.transport.headers=w.headers;
    if(w['max-early-data'])p.transport.max_early_data=w['max-early-data'];
    if(w['early-data-header-name'])p.transport.early_data_header_name=w['early-data-header-name'];
  }
  if(n.network==='grpc')p.transport={type:'grpc',service_name:n['grpc-opts']?.['grpc-service-name']||''};
  return p;
}
