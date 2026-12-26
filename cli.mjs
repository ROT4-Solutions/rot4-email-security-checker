import { audit,DEFAULT_SELECTORS } from './docs/core.mjs';
import {resolveTxt,resolveMx} from 'node:dns/promises';
const args=process.argv.slice(2),domain=args[0];
if(!domain||domain==='--help'){console.log('Usage: node cli.mjs example.com [selector1,selector2]');process.exit(domain?0:1)}
const resolver=async(n,t)=>{try{return t==='TXT'?(await resolveTxt(n)).map(v=>v.join('')):(await resolveMx(n)).map(v=>v.priority+' '+v.exchange)}catch(e){if(['ENODATA','ENOTFOUND'].includes(e.code))return [];throw e}};
try{console.log(JSON.stringify(await audit(domain,args[1]||DEFAULT_SELECTORS,resolver),null,2))}catch(e){console.error(e.message);process.exitCode=1}
