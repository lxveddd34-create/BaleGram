import {test} from 'node:test'
import assert from 'node:assert/strict'
import {messenger} from './messenger-api.mjs'
const me='00000000-0000-4000-8000-000000000001',key='00000000-0000-4000-8000-000000000002'
const data='data:audio/mpeg;base64,'+Buffer.alloc(100).toString('base64')
function mock(slots=[]){
 const writes=[]
 const db=async(path,method,body)=>{
 if(path.startsWith('bale_sessions?'))return [{user_id:me}]
 if(method)writes.push({path,method,body})
 if(path.startsWith('bale_users?'))return [{id:me,premium_until:'2099-01-01',...body}]
 if(path.startsWith('bale_tracks34?'))return slots.map(slot=>({id:key,slot,title:'Track',media:data}))
 throw Error(path)
 }
 const api=messenger({db,fail:(s,status=400)=>Object.assign(Error(s),{status})})
 return {writes,call:(op,b)=>api({op,token:'a'.repeat(64),...b})}
}
test('profile decorations saved and returned',async()=>{
 const {call}=mock()
 const r=await call('profile',{name:'Test',username:'demo',account:{frame:11}})
 assert.equal(r.user.frame,11)
})
test('track owner from session, free slot, scoped deletion',async()=>{
 const {call,writes}=mock([0,2])
 await call('upload34',{title:'test',data,owner:key})
 assert.equal(writes[0].body.owner_id,me);assert.equal(writes[0].body.slot,1)
 await call('remove34',{key,owner:key})
 assert.ok(writes[1].path.includes('owner_id=eq.'+me))
})
test('reject sixth track and invalid format',async()=>{
 const {call}=mock([0,1,2,3,4])
 await assert.rejects(call('upload34',{title:'T',data}),/пять/)
 await assert.rejects(call('upload34',{title:'T',data:'invalid'}),/аудио/)
})
test('playlist returns metadata only',async()=>{
 const {call}=mock([0])
 assert.deepEqual((await call('playlist34',{owner:me})).tracks,[{slot:0,id:key,title:'Track'}])
 assert.equal((await call('audio34',{key})).data,data)
})
