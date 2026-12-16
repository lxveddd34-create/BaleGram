import test from 'node:test';
import assert from 'node:assert/strict';
import {bots29} from './bots29.mjs';
import {payments29} from './pay29.mjs';
const fail=(msg,status=400)=>Object.assign(Error(msg),{status});
const user={id:'00000000-0000-4000-8000-000000000001'};
const botid='00000000-0000-4000-8000-000000000002';
const orderid='00000000-0000-4000-8000-000000000003';
test('bot creation hashes token, validates commands and restricts token access',async()=>{
 const events=[];let studio=bots29({fail,db:async(p,m,b)=>{events.push([p,m,b]);if(m==='POST')return [{id:botid,...b}];return []}});
 let r=await studio.handle(user,{op:'bots29-create',name:'Test',username:'test_bot'});
 assert.match(r.token,/^bg_[a-f0-9]{64}$/);
 const body=events.find(e=>e[1]==='POST')[2];assert.equal(body.token_hash.length,64);assert.notEqual(body.token_hash,r.token);assert.equal(body.owner_id,user.id);
 await assert.rejects(studio.external({},'invalid'),{status:401});
 await assert.rejects(studio.handle(user,{op:'bots29-save',bot:botid,name:'X',rules:[]}),{status:403});
});
test('bot message uses scoped transactional RPC, no arbitrary script',async()=>{
 let call;const studio=bots29({fail,db:async(...args)=>{call=args;return []}});
 await studio.handle(user,{op:'bots29-send',bot:botid,text:' /start '});
 assert.equal(call[0],'rpc/bale_bot_send29');assert.equal(call[2].p_actor,user.id);assert.equal(call[2].p_text,'/start');
});
test('Stars shop disabled by default, server prices and receipt/recipient separated',async()=>{
 const calls=[], telegram=[]; const p=payments29({fail,db:async(path,method,body)=>{calls.push([path,method,body]);if(path==='rpc/bale_star_authorize29'||path==='rpc/bale_star_deliver29')return true;if(path==='rpc/bale_star_paid29')return 'paid';return []},tg:async(...a)=>telegram.push(a)});
 delete process.env.BALE_STARS_ENABLED;await assert.rejects(p.quote(user,{product:'lumo50'}),{status:503});
 process.env.BALE_STARS_ENABLED='true';let r=await p.quote(user,{product:'lumo50',stars:1});assert.equal(r.stars,25);assert.match(r.url,/buy29_/);
 await p.checkout({invoice_payload:'bg29:'+orderid,currency:'XTR',total_amount:25,id:'q',from:{id:123}});assert.equal(telegram.at(-1)[1].ok,true);
 await p.paid({chat:{id:123},from:{id:123},successful_payment:{invoice_payload:'bg29:'+orderid,currency:'XTR',total_amount:25,telegram_payment_charge_id:'charge'}});
 assert.ok(calls.some(x=>x[0]==='rpc/bale_star_paid29'));assert.ok(!calls.some(x=>x[0]==='rpc/bale_star_deliver29'));
 await p.recipient({chat:{id:123},from:{id:123},text:'/recipient '+orderid+' +888123'});assert.equal(calls.at(-1)[2].p_number,'+888123');
 delete process.env.BALE_STARS_ENABLED;
});
