const fs=require('node:fs');
const assert=require('node:assert/strict');
const path=require('node:path');
globalThis.crypto??=require('node:crypto').webcrypto;
require(path.resolve(process.argv[2]));
(async()=>{
 const go=new Go();
 const instance=await WebAssembly.instantiate(fs.readFileSync(process.argv[3]),go.importObject);
 void go.run(instance.instance);
 for(let n=0;n<100&&!globalThis.secureMessagingDemoApply;n++)await new Promise(r=>setTimeout(r,20));
 assert.equal(typeof globalThis.secureMessagingDemoApply,'function');
 const c={id:'synthetic-demo',op_id:'submit-1',action:'submit',expected:0};
 const apply=c=>JSON.parse(secureMessagingDemoApply(JSON.stringify(c)));
 const first=apply(c);assert.equal(first.state,'accepted');assert.deepEqual(apply(c),first);
 assert.equal(apply({...c,expected:1}).error,'idempotency_conflict');
 assert.equal(apply({id:c.id,op_id:'start-1',action:'start',expected:1}).state,'sending');
 assert.equal(JSON.parse(secureMessagingDemoState()).version,2);
 console.log('WASM demo lifecycle and replay PASS');process.exit(0);
})().catch(e=>{console.error(e);process.exit(1)});
