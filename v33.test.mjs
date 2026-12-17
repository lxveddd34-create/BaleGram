import {test} from 'node:test';
import assert from 'node:assert/strict';
import {messenger} from './messenger-api.mjs';
import {maxBytes,validateCrown,motion33} from './motion33.mjs';
import {ADMIN_IDS} from './commerce.mjs';
const actor='00000000-0000-4000-8000-000000000001',owner='00000000-0000-4000-8000-000000000002',token='1'.repeat(64);
const crown={position:'edge',size:21,x:-3,y:4};
function setup(admin=false){
 let patches=[],db=async(path,method,body)=>{
 if(path.startsWith('bale_sessions?'))return [{user_id:actor}];
 if(method==='PATCH'){patches.push({path,body});return [{id:owner,...body}]}
 if(path.startsWith('bale_users?'))return [{id:actor,telegram_id:admin?[...ADMIN_IDS][0]:1,crown33:crown}];
 if(path.startsWith('bale_chat_members?'))return [{chat_id:owner}];
 if(path.startsWith('bale_chats?'))return [{kind:'direct'}];
 if(path.startsWith('bale_messages?select='))return [{id:owner,body:body.body}];
 if(path==='rpc/bale_motion_set33'){patches.push(body);return null}
 throw Error(path)
 };
 return {patches,handle:messenger({db,fail:(msg,status=400)=>Object.assign(Error(msg),{status})})}
}
test('non-premium attachment 20 MiB passes, +1 byte fails',async()=>{
 let {handle}=setup();for(let n of [maxBytes,maxBytes+1]){
 const data='data:application/octet-stream;base64,'+Buffer.alloc(n).toString('base64');
 let request=handle({op:'send-media',chat:owner,kind:'file',data,token});
 if(n===maxBytes)assert.equal((await request).message.id,owner);else await assert.rejects(request,{status:400})
 }
});
test('crown does not grant admin access',async()=>{let {handle,patches}=setup();await assert.rejects(handle({op:'crown33',owner,crown,token}),{status:403});assert.equal(patches.length,0)});
test('admin grant + revoke only change crown field',async()=>{let {handle,patches}=setup(true);
 for(let x of [crown,null])assert.deepEqual((await handle({op:'crown33',owner,crown:x,token})).crown,x);
 assert.deepEqual(patches.map(x=>x.body),[{crown33:crown},{crown33:null}]);assert(patches[0].path.includes(owner))});
test('unknown crown layout and invalid bounds rejected',()=>{for(let v of [{size:37},{x:25},{y:-25},{position:'bad'}, {size:'12px'}])assert.throws(()=>validateCrown({...crown,...v}));for(let position of ['next','avatar','edge'])assert.equal(validateCrown({...crown,position}).position,position)});
test('profile media removal scoped to session owner',async()=>{let {handle,patches}=setup();await handle({op:'motion-set33',slot:'banner',owner,remove:true,token});assert.equal(patches[0].p_owner,actor);assert.equal(patches[0].p_media,null)});
test('spoofed profile video rejected',async()=>{await assert.rejects(motion33('data:video/mp4;base64,'+Buffer.alloc(20).toString('base64'),'banner'),{status:400})});
