export const DEFAULT_SELECTORS=['default','selector1','selector2','google','s1','s2','k1'];
const STATUS={ok:'pass',warn:'review',bad:'issue',unknown:'unknown'};
const result=(name,state,summary,records=[],notes=[])=>({name,state,summary,records,notes});
export function domainName(raw){
  let s=String(raw).trim().replace(/\.$/,'');
  if(/[\s/@:#?\\]/.test(s))throw Error('Enter a domain name only, without https:// or email address.');
  try{s=new URL('https://'+s).hostname.toLowerCase()}catch{throw Error('Invalid domain name.')}
  if(s.length>253||!s.includes('.')||!s.split('.').every(l=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l))||/^\d+(?:\.\d+)+$/.test(s))throw Error('Invalid domain name.');
  return s;
}
export function selectors(raw){
  const list=Array.isArray(raw)?raw:String(raw||'').split(/[\s,]+/);
  const names=[...new Set(list.map(s=>s.trim().toLowerCase()).filter(Boolean))];
  if(names.length>15||names.some(s=>s.length>120||!s.split('.').every(l=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l))))throw Error('Use up to 15 valid DKIM selectors, separated by commas or spaces.');
  return names;
}
export function parseTxt(data){
  if(!data.startsWith('"'))return data;
  return Array.from(data.matchAll(/"((?:\\.|[^"\\])*)"/g),m=>m[1].replace(/\\(\d{3}|.)/g,(_,v)=>/^\d{3}$/.test(v)?String.fromCharCode(Number(v)):v)).join('');
}
export async function doh(name,type){
  const u=new URL('https://dns.google/resolve');u.search=new URLSearchParams({name,type,edns_client_subnet:'0.0.0.0/0'});
  const r=await fetch(u,{headers:{Accept:'application/dns-json'},signal:AbortSignal.timeout(8000)});
  if(!r.ok)throw Error('DNS resolver HTTP '+r.status);
  const d=await r.json();
  if(d.Status===3)return [];
  if(d.Status!==0||d.TC)throw Error('DNS query failed or truncated (status '+d.Status+')');
  return (d.Answer||[]).filter(a=>a.type===(type==='TXT'?16:15)).map(a=>type==='TXT'?parseTxt(a.data):a.data);
}
const spfRecords=xs=>xs.filter(x=>/^v=spf1(?:\s|$)/i.test(x));
function tags(s){
  const parsed={};const errors=[];
  for(const part of s.split(';').map(x=>x.trim()).filter(Boolean)){
    const i=part.indexOf('=');
    if(i<1){errors.push('Malformed tag: '+part);continue}
    const k=part.slice(0,i).trim().toLowerCase(),v=part.slice(i+1).trim();
    if(Object.hasOwn(parsed,k))errors.push('Duplicate tag: '+k);
    else Object.defineProperty(parsed,k,{value:v,enumerable:true});
  }
  return {parsed,errors};
}
export async function checkSPF(domain,resolve){
  const rs=spfRecords(await resolve(domain,'TXT'));
  if(!rs.length)return result('SPF',STATUS.bad,'No SPF record at the queried domain.',[],['Publish one SPF record that authorizes your actual envelope senders.']);
  if(rs.length!==1)return result('SPF',STATUS.bad,'Multiple SPF records found.',rs,['Merge authorized senders into one SPF policy.']);
  const notes=[],issues=[];let count=0;let incomplete=false;
  const cache=new Map([[domain,rs]]);
  async function walk(host,record,path){
    if(path.includes(host)){issues.push('Circular SPF reference: '+[...path,host].join(' → '));return}
    if(path.length>=12){incomplete=true;return}
    const terms=record.trim().split(/\s+/).slice(1);
    let redirect=null,all=null,allSeen=false;
    const refs=[];
    for(const t of terms){
      if(/^redirect=/i.test(t)){if(redirect!==null)issues.push('Duplicate redirect at '+host);redirect=t.slice(t.indexOf('=')+1);continue}
      if(/^[a-z][a-z0-9_.-]*=/i.test(t))continue;
      if(allSeen)continue;
      const m=t.match(/^([+~?\-]?)([a-z0-9]+)(?=[:/]|$)/i);
      if(!m){issues.push('Unrecognized SPF term at '+host+': '+t);continue}
      const mech=m[2].toLowerCase(),q=m[1]||'+';
      if(mech==='all'){all=q;allSeen=true;if(!/^[+~?\-]?all$/i.test(t))issues.push('Malformed all mechanism at '+host);if(q==='+')issues.push('Permissive +all at '+host);continue}
      if(['include','a','mx','ptr','exists'].includes(mech)){
        count++;
        if(mech==='ptr')notes.push('Deprecated ptr mechanism at '+host+'.');
        if(mech==='include')refs.push(t.replace(/^[+~?\-]?include:/i,''));
      }else if(!['ip4','ip6'].includes(mech))issues.push('Unrecognized SPF mechanism at '+host+': '+mech);
    }
    if(!allSeen&&redirect!==null){count++;refs.push(redirect)}
    if(!path.length){notes.push(all===null?'No explicit all mechanism at the root. Review redirect or implicit neutral behavior.':'Root all qualifier: '+all+'all.');}
    for(const raw of refs){
      if(raw.includes('%')){notes.push('Macro-based SPF reference cannot be expanded without message context.');incomplete=true;continue}
      let target;try{target=domainName(raw)}catch{issues.push('Invalid or unsupported SPF target at '+host);continue}
      if(count>10){incomplete=true;break}
      try{
        if(!cache.has(target))cache.set(target,spfRecords(await resolve(target,'TXT')));
        const nested=cache.get(target);
        if(nested.length!==1){issues.push('SPF reference must have exactly one SPF record: '+target);continue}
        await walk(target,nested[0],[...path,host]);
      }catch{notes.push('Could not resolve SPF reference: '+target);incomplete=true;}
    }
  }
  await walk(domain,rs[0],[]);
  notes.unshift('Static DNS-triggering term count: '+count+' (not a per-message SPF evaluation; execution paths vary).');
  if(count>10)notes.push('Potentially exceeds SPF’s 10-term evaluation limit; check actual envelope-sender scenarios.');
  const rootAll=rs[0].match(/(?:^|\s)([~?\-]|\+)?all(?:\s|$)/i);
  if(rootAll&&!['-','+'].includes(rootAll[1]||'+'))notes.push('Review the softfail or neutral policy after confirming all legitimate senders.');
  if(incomplete)notes.push('Static traversal is incomplete; review the SPF chain manually.');
  return result('SPF',issues.length?STATUS.bad:count>10||incomplete||!rootAll||rootAll[1]!=='-'?STATUS.warn:STATUS.ok,issues.length?issues.join(' · '):'One SPF record found.',rs,notes);
}
export async function checkDMARC(domain,resolve){
  const rs=(await resolve('_dmarc.'+domain,'TXT')).filter(x=>/^v\s*=\s*DMARC1\s*(?:;|$)/.test(x));
  if(!rs.length)return result('DMARC',STATUS.unknown,'No explicit DMARC record at this exact domain.',[],['An inherited policy may apply; organizational-domain discovery is not evaluated.']);
  if(rs.length!==1)return result('DMARC',STATUS.bad,'Multiple DMARC records found.',rs,['Publish one valid DMARC policy record.']);
  const {parsed:t,errors}=tags(rs[0]),notes=[];
  if(!['none','quarantine','reject'].includes(t.p))errors.push('Missing or invalid p policy; review reporting-only fallback behavior.');
  for(const k of ['sp','np'])if(t[k]&&!['none','quarantine','reject'].includes(t[k]))errors.push('Invalid '+k+' policy.');
  for(const k of ['adkim','aspf'])if(t[k]&&!['r','s'].includes(t[k]))errors.push('Invalid '+k+' alignment mode.');
  if(t.t&&!['y','n'].includes(t.t))errors.push('Invalid test mode t.');
  if(t.pct!==undefined)notes.push('Legacy pct tag is obsolete in RFC 9989; older receivers may still interpret it.');
  if(t.t==='y')notes.push('Test mode requests a less restrictive policy under RFC 9989.');
  if(!t.rua)notes.push('Consider aggregate reporting (rua) to review mail flows.');
  if(t.p==='none')notes.push('Monitoring policy; evaluate reports and alignment before choosing a stronger policy.');
  if(t.p==='reject')notes.push('Reject is not universally appropriate, especially for general-purpose domains using mailing lists.');
  return result('DMARC',errors.length?STATUS.bad:t.p==='none'||t.t==='y'||t.pct!==undefined?STATUS.warn:STATUS.ok,errors.length?errors.join(' · '):'Published policy: '+t.p,rs,notes);
}
export async function checkDKIM(domain,requested,resolve){
  const checks=await Promise.all(requested.map(async s=>{
    const q=s+'._domainkey.'+domain;
    try{
      const rs=(await resolve(q,'TXT')).filter(x=>/(?:^|;)\s*(?:v\s*=\s*DKIM1|p\s*=)/i.test(x));
      if(!rs.length)return {selector:s,state:'unknown',summary:'No matching key at this selector.',records:[]};
      if(rs.length>1)return {selector:s,state:'issue',summary:'Multiple key records.',records:rs};
      const {parsed:t,errors}=tags(rs[0]);
      if(t.v&&t.v!=='DKIM1')errors.push('Unexpected DKIM version.');
      if(!Object.hasOwn(t,'p'))errors.push('Missing public key tag.');
      const key=(t.p||'').replace(/\s/g,'');
      if(!key)errors.push('Empty or revoked public key.');
      else if(!/^[A-Za-z0-9+/]+={0,2}$/.test(key)||key.length%4===1)errors.push('Public key does not look like base64.');
      if(t.k&&!['rsa','ed25519'].includes(t.k.toLowerCase()))errors.push('Unknown key type.');
      return {selector:s,state:errors.length?'issue':'pass',summary:errors.length?errors.join(' · '):'Public key record present (not a signature verification).',records:rs};
    }catch(e){return {selector:s,state:'unknown',summary:'DNS error: '+e.message,records:[]}}
  }));
  const found=checks.filter(x=>x.state==='pass').length;
  return {...result('DKIM',checks.some(x=>x.state==='issue')?'issue':found?'pass':'unknown',found?found+' selector(s) published a key.':'No usable key confirmed for tested selectors.',[],['Unknown selectors do not prove DKIM is absent. Obtain the s= selector and d= signing domain from an authorized message’s DKIM-Signature header. Key presence is not cryptographic validation.']),checks};
}
export async function audit(raw,rawSelectors=DEFAULT_SELECTORS,resolve=doh){
  const domain=domainName(raw), ss=selectors(rawSelectors);
  async function safe(name,fn){try{return await fn()}catch(e){return result(name,'unknown','DNS lookup failed: '+e.message)}}
  const results=await Promise.all([
    safe('SPF',()=>checkSPF(domain,resolve)),safe('DKIM',()=>checkDKIM(domain,ss,resolve)),safe('DMARC',()=>checkDMARC(domain,resolve)),
    safe('MX',async()=>{const records=await resolve(domain,'MX');return result('MX',records.length?'pass':'unknown',records.length?'MX records published.':'No explicit MX records.',records,['MX presence alone does not confirm mail delivery.']);})
  ]);
  return {domain,selectors:ss,generatedAt:new Date().toISOString(),results,scope:'DNS-only configuration review. No messages sent; no signature, alignment, or full SPF path evaluation.'};
}
