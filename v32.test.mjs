import {test} from 'node:test';
import assert from 'node:assert/strict';
import {messenger} from './messenger-api.mjs';
const actor='00000000-0000-4000-8000-000000000001',peer='00000000-0000-4000-8000-000000000002',chat='00000000-0000-4000-8000-000000000003',token='0'.repeat(64);
const fail=(message,status=400)=>Object.assign(Error(message),{status});
function setup(owner=actor){let log=[];let handle=messenger({fail,db:async(path,method,body)=>{log.push({path,method,body});if(path.startsWith('bale_sessions?'))return [{user_id:actor}];if(path.startsWith('bale_users?'))return [{id:actor,last_seen:new Date().toISOString()}];if(path==='rpc/bale_create_chat31'||path==='rpc/bale_join_chat31')return chat;if(path.startsWith('bale_chat_members?'))return [{chat_id:chat,user_id:actor}];if(path.startsWith('bale_chats?id='))return [{kind:'channel',owner_id:owner}];if(path==='bale_messages'||path.startsWith('bale_messages?select='))return [{id:chat,...body}];return []}});return {handle,log}}
test('reaction identity is server derived',async()=>{const {handle,log}=setup();await handle({op:'action32',action:'react',emoji:'🔥',chat,message:peer,token,actor:peer});assert.equal(log.at(-1).body.actor,actor)});
test('foreign edit cannot succeed',async()=>{let {handle,log}=setup();await assert.rejects(handle({op:'action32',action:'edit',chat,message:peer,text:'test',token}),{status:403});assert(log.at(-1).path.includes('sender_id=eq.'+actor))});
test('round MIME with codecs',async()=>{let {handle}=setup();let j=await handle({op:'send-media',token,chat,data:'data:video/webm;codecs=vp8,opus;base64,AAAA',kind:'round'});assert.equal(j.message.attachment_kind,'round')});
test('voice caption persisted',async()=>{let {handle}=setup();let j=await handle({op:'send-media',token,chat,data:'data:audio/webm;base64,AAAA',kind:'voice',caption:'Привет'});assert.equal(j.message.event_data.caption,'Привет')});
test('story avoids returning a large media body',async()=>{let {handle,log}=setup();await handle({op:'story-add26',token,kind:'photo',media:'data:image/png;base64,AAAA',caption:'test'});assert.equal(log.at(-1).path,'bale_stories26?select=id');assert.equal(log.at(-1).body.owner_id,actor)});
test('unknown call ICE denied',async()=>{let {handle}=setup();await assert.rejects(handle({op:'ice32',id:chat,token,list:[]}),{status:403})});
test('reject fake recording type',async()=>{let {handle}=setup();await assert.rejects(handle({op:'send-media',token,chat,kind:'round',data:'data:image/jpeg;base64,AAAA'}))});
