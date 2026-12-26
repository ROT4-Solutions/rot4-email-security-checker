import {audit,DEFAULT_SELECTORS,selectors} from './core.mjs';
const $=id=>document.getElementById(id);let report;
const create=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined)e.textContent=text;return e};
const labels={pass:'Present / observed',review:'Review',issue:'Issue',unknown:'Unknown'};
function render(r){
 report=r;$('results').hidden=false;$('resultTitle').textContent=r.domain;$('scope').textContent=r.scope;
 $('summary').replaceChildren();$('cards').replaceChildren();
 for(const state of ['pass','review','issue','unknown'])$('summary').append(create('span','pill '+state,r.results.filter(x=>x.state===state).length+' '+labels[state]));
 for(const x of r.results){
  const card=create('article','card'), head=create('div','card-top');
  head.append(create('h3','',x.name),create('span','pill '+x.state,labels[x.state]));card.append(head,create('p','lead',x.summary));
  for(const rec of x.records||[])card.append(create('code','record',rec));
  if(x.notes?.length){const ul=create('ul');for(const note of x.notes)ul.append(create('li','',note));card.append(ul)}
  for(const c of x.checks||[]){const detail=create('details','selector');detail.append(create('summary',c.state,c.selector+' · '+labels[c.state]),create('p','',c.summary));for(const rec of c.records)detail.append(create('code','record',rec));card.append(detail)}
  $('cards').append(card);
 }
}
async function run(demo=false){
 $('run').disabled=true;$('demo').disabled=true;$('message').textContent=demo?'Loading simulated example…':'Querying public DNS…';$('results').hidden=true;report=null;
 try{
  const ss=$('selectors').value.trim()?selectors($('selectors').value):DEFAULT_SELECTORS;
  const sample={'example.test/TXT':['v=spf1 include:mail.example.test -all'],'mail.example.test/TXT':['v=spf1 ip4:192.0.2.0/24 -all'],'_dmarc.example.test/TXT':['v=DMARC1; p=none; rua=mailto:reports@example.test'],'selector1._domainkey.example.test/TXT':['v=DKIM1; p=QUJDRA=='],'example.test/MX':['10 mail.example.test.']};
  const r=await audit(demo?'example.test':$('domain').value,ss,demo?async(n,t)=>sample[n+'/'+t]||[]:undefined);
  if(demo)r.scope='Simulated example, not live DNS. DKIM key is synthetic.';
  render(r);$('message').textContent=demo?'Example data only.':'DNS review completed.';
 }catch(e){$('message').textContent=e.message;}
 finally{$('run').disabled=false;$('demo').disabled=false}
}
$('audit').onsubmit=e=>{e.preventDefault();run()};$('demo').onclick=()=>run(true);
$('export').onclick=()=>{if(!report)return;const url=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:'application/json'}));const a=create('a');a.href=url;a.download='rot4-email-'+report.domain+'.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)};
