import {test} from 'node:test'
import assert from 'node:assert/strict'
import {messenger} from './messenger-api.mjs'
const user='11111111-1111-4111-a111-111111111111',other='22222222-2222-4222-a222-222222222222',token='f'.repeat(64)
process.env.MESSENGER_OTP_SECRET='test-only'
function setup(profile35=user){
 const requests=[],state={id:user,username:'demo',telegram_id:123,last_seen:new Date().toISOString()}
 let guard
 const db=async(path,method,data)=>{
  requests.push({path,method,data})
  if(path.startsWith('bale_sessions?'))return [{user_id:user,bale_users:state}];
  if(path.startsWith('bale_security35')){
   if(method==='DELETE'){guard=null;return [{}]}
   if(method)guard=data
   return guard?[guard]:[]
  }
  if(path.startsWith('bale_numbers?'))return [{owner_id:user,profile35}]
  if(path.startsWith('bale_users?'))return [state]
  if(path==='rpc/bale_request35')return
  if(path==='rpc/bale_thread35')return data.p_chat===user?[]:null
  if(path==='rpc/bale_list35')return Array.from({length:50},()=>({kind:'direct',peer:{id:other,display_name:'Test',telegram_id:456}}))
  throw Error(path)
 }
 const handle=messenger({db,tg:async()=>{},fail:(msg,status=400)=>Object.assign(Error(msg),{status})})
 return {requests,call:(op,b={})=>handle({op,token,...b},'test')}
}
test('password gate precedes challenge, disable requires existing password',async()=>{
 const {requests,call}=setup(),password='sample pass 35',number='+17775555555'
 await call('password35',{password})
 assert.notEqual(requests.find(x=>x.method==='POST').data.password_hash,password)
 assert.deepEqual(await call('request',{number}),{needPassword:true})
 await assert.rejects(call('request',{number,password:'bad password'}),{status:403})
 assert(!requests.some(x=>x.path==='rpc/bale_request35'))
 assert((await call('request',{number,password})).challenge)
 assert(requests.find(x=>x.path==='rpc/bale_request35').data.p_revision)
 await assert.rejects(call('password35',{disable:true,old:'bad pass'}),{status:403})
 assert.equal((await call('password35',{disable:true,old:password})).enabled,false)
})
test('new number receives unbound challenge, old number change disabled',async()=>{
 const {requests,call}=setup(null)
 await call('request',{number:'+77712345678'})
 assert.equal(requests.at(-1).data.p_target,null)
 await assert.rejects(call('number32'))
})
test('premium gates apply on server',async()=>{
 const {call}=setup()
 await assert.rejects(call('motion-set33',{slot:'banner',data:'x'}),{status:403})
 await assert.rejects(call('profile',{name:'Test',username:'demo',account:{frame:2}}),{status:403})
 await assert.rejects(call('motion-set33',{slot:'avatar',data:'x'}),{status:400})
})
test('50 chats cost session + one list query and no private peer fields',async()=>{
 const {requests,call}=setup()
 let {chats}=await call('chats')
 assert.equal(chats.length,50);assert.equal(requests.length,2);assert.equal(chats[0].peer.telegram_id,undefined)
 assert.deepEqual((await call('messages',{chat:user})).messages,[])
 await assert.rejects(call('messages',{chat:other}),{status:403})
})
