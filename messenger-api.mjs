import {scrypt,timingSafeEqual} from 'node:crypto';
import {promisify} from 'node:util';
const derive35=promisify(scrypt);
async function password35(secret,stored){
 if(typeof secret!=='string'||secret.length<8||secret.length>128)return false;
 const salt=stored?stored.split('.')[0]:randomBytes(16).toString('hex');
 const key=await derive35(secret,salt,64,{N:32768,r:8,p:3,maxmem:67108864});
 return stored?timingSafeEqual(key,Buffer.from(stored.split('.')[1],'hex')):salt+'.'+key.toString('hex')
}
const plus35=u=>Date.parse(u.premium_until)>Date.now();
import {motion33,validateCrown,maxBytes} from './motion33.mjs';
import {isAdmin,packs,enabled} from './commerce.mjs';
import {randomInt,randomBytes,randomUUID,createHmac,createHash,createCipheriv,createDecipheriv} from 'node:crypto';
// AES-GCM envelope for own Bale Gram login codes, never third-party codes.
const inboxKey=()=>createHash('sha256').update('bale-inbox-v2:'+ (process.env.MESSENGER_OTP_SECRET||process.env.WEBHOOK_SECRET)).digest();
export function sealCode(code,challenge){const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',inboxKey(),iv);c.setAAD(Buffer.from(challenge));return Buffer.concat([iv,c.update(code,'utf8'),c.final(),c.getAuthTag()]).toString('hex')}
export function openCode(box,challenge){const v=Buffer.from(box,'hex'),c=createDecipheriv('aes-256-gcm',inboxKey(),v.subarray(0,12));c.setAAD(Buffer.from(challenge));c.setAuthTag(v.subarray(-16));return Buffer.concat([c.update(v.subarray(12,-16)),c.final()]).toString('utf8')}
const digest=x=>createHash('sha256').update(x).digest('hex');
const id=x=>{if(typeof x!=='string'||!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(x))throw Object.assign(Error('Некорректный ID'),{status:400});return x};
const pub=u=>({id:u.id,frame:plus35(u)?u.account32?.frame||0:0,crown:u.crown33||null,avatarMotion:u.avatar33||null,bannerMotion:plus35(u)?u.banner33||null:null,name:u.display_name||'Bale Gram',username:u.username,bio:u.bio,birthday:u.account32?.hidden?null:u.birthday||null,channel:u.account32?.channel||null,number:u.share_number?u.virtual_number:null,lastSeen:u.share_activity?u.last_seen:null,verified:!!u.verified,role:u.verification_role||null,verifiedAt:u.verified_at||null,premium:Date.parse(u.premium_until)>Date.now(),banner:u.banner_path||null,avatar:/^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(u.avatar_path||'')?u.avatar_path:null});
const self=(u,loginNumber=null)=>({...pub(u),account:u.account32||{},birthday:u.birthday,number:loginNumber||null,shareNumber:!!u.share_number,shareActivity:u.share_activity!==false,balance:u.balance,premium:Date.parse(u.premium_until)>Date.now(),isAdmin:isAdmin(u),starsEnabled:enabled()});
const catalogId26=x=>{if(typeof x!=='string'||!/^[a-z0-9_]{1,60}$/.test(x))throw Object.assign(Error('Некорректный подарок'),{status:400});return x};
const meta26=b=>{let x={};if(b.kind==='voice'&&typeof b.caption==='string')x.caption=b.caption.slice(0,8000);if(['gif','sticker'].includes(b.mediaKind))x.kind=b.mediaKind;if(b.reply&&typeof b.reply==='object')x.reply={name:String(b.reply.name||'').slice(0,60),text:String(b.reply.text||'').slice(0,800)};if(typeof b.forward==='string')x.forward=b.forward.slice(0,60);return Object.keys(x).length?x:null};
export function messenger({db,tg,subscribed,fail,shop,pay29,studio29}){
 const otp=(i,c)=>createHmac('sha256',process.env.MESSENGER_OTP_SECRET||process.env.WEBHOOK_SECRET).update(i+':'+c).digest('hex');
 const limits=new Map();
 function limit(k,n,ms){const t=Date.now();if(limits.size>10000)for(const [key,v] of limits)if(v.until<t)limits.delete(key);let v=limits.get(k);if(!v||v.until<t){v={count:0,until:t+ms};limits.set(k,v)}if(++v.count>n)throw fail('Слишком много запросов. Попробуйте позже.',429)}
 return async function handle(b,ip){
 const op=String(b.op||''); if(op==='request'){
 limit('req:'+ip,20,3600000);const number=String(b.number||'').replace(/\s/g,'');if(!/^\+\d{1,12}$/.test(number))throw fail('Введите внутренний номер Bale Gram');
 const mode=b.mode==='register'?'register':'login';
 const [n]=await db('bale_numbers?number=eq.'+encodeURIComponent(number)+'&select=owner_id,profile35');
 if(!n)throw fail('Номер не найден. Получите номер у бота.',404);
 const [u]=await db('bale_users?id=eq.'+id(n.owner_id));if(!u||u.banned)throw fail('Аккаунт недоступен',403);
 const target=n.profile35||null;
 const profile=target===u.id?u:target?(await db('bale_users?id=eq.'+id(target)))[0]:null;
 if(profile?.banned||profile?.deleted36)throw fail('Аккаунт недоступен',403);
 if(mode==='register'&&profile?.username)throw fail('Аккаунт уже существует. Выберите вход.',409);
 const [guard]=target?await db('bale_security35?user_id=eq.'+target):[];
 if(guard){
  if(!b.password)return {needPassword:true};
  limit('password:'+target,8,900000);
  if(!await password35(b.password,guard.password_hash))throw fail('Неверный пароль',403)
 }
 const challenge=randomUUID(),code=String(randomInt(1000000)).padStart(6,'0');
 await db('rpc/bale_request35','POST',{p_target:target,p_revision:guard?.version||null,p_user:u.id,p_number:number,p_id:challenge,p_digest:otp(challenge,code),p_cipher:sealCode(code,challenge)});
 const site=(process.env.PUBLIC_URL||(process.env.RAILWAY_PUBLIC_DOMAIN?'https://'+process.env.RAILWAY_PUBLIC_DOMAIN:'')).replace(/\/$/,'');
 // Notification only; code itself is available exclusively inside authenticated Mini App.
 void tg('sendMessage',{chat_id:u.telegram_id,text:'Пришёл код для '+number+' в Bale Gram. Откройте входящие в Mini App. Код действует 5 минут.',reply_markup:{inline_keyboard:[[{text:'Открыть входящие',web_app:{url:site+'/?number='+encodeURIComponent(number)}}]]}}).catch(e=>console.error('Bale notification failed:',e.message))
 return {challenge}; }
 if(op==='verify'){limit('verify:'+ip,60,3600000);const challenge=id(b.challenge),code=String(b.code||'');if(!/^\d{6}$/.test(code))throw fail('Введите 6 цифр');const token=randomBytes(32).toString('hex');const uId=await db('rpc/bale_verify35','POST',{p_id:challenge,p_digest:otp(challenge,code),p_token:digest(token)});if(!uId)throw fail('Неверный или просроченный код',401);const [u]=await db('bale_users?id=eq.'+id(uId));if(!u||u.banned||u.deleted36)throw fail('Нет доступа',401);const [session]=await db('bale_sessions?token_digest=eq.'+digest(token)+'&select=login_number');return {token,user:self(u,session?.login_number)};}
 if(!/^[a-f0-9]{64}$/.test(b.token||''))throw fail('Войдите в аккаунт',401);
 const hash=digest(b.token);const [s]=await db('bale_sessions?token_digest=eq.'+hash+'&revoked_at=is.null&expires_at=gt.'+encodeURIComponent(new Date().toISOString())+'&select=user_id,login_number,bale_users(*)');if(!s)throw fail('Сессия истекла',401);const u=s.bale_users||(await db('bale_users?id=eq.'+id(s.user_id)))[0];if(!u||u.banned||u.deleted36)throw fail('Нет доступа',401);
 const me=u.id;
 if(op==='number36'){
  if(!isAdmin(u))throw fail('Нет доступа',403);
  const number=String(b.number||'').trim();
  if(!/^\+\d{1,12}$/.test(number)||b.old!==s.login_number||number===b.old)throw fail('Проверьте старый и новый номер');
  if(!await db('rpc/bale_number36','POST',{p_actor:me,p_new:number,p_old:b.old}))throw fail('Номер занят, зарезервирован или уже изменён',409);
  return {number}
 }
 if(op==='delete36'){
  if(b.confirm!=='УДАЛИТЬ'||b.account!==me)throw fail('Подтвердите удаление');
  limit('remove36:'+me,5,900000);
  const [guard]=await db('bale_security35?user_id=eq.'+me);
  if(guard&&!await password35(b.password,guard.password_hash))throw fail('Неверный пароль',403);
  if(!await db('rpc/bale_remove36','POST',{p_actor:me,p_revision:guard?.version||null}))throw fail('Повторите подтверждение',409);
  return {deleted:true}
 }
 if(op==='security35'||op==='password35'){
  const path='bale_security35?user_id=eq.'+me;
  const [guard]=await db(path);
  if(op==='security35')return {enabled:!!guard};
  limit('set35:'+me,8,900000);
  if(guard&&!await password35(b.old,guard.password_hash))throw fail('Неверный пароль',403);
  const versioned=guard?path+'&version=eq.'+guard.version:path;
  if(b.disable===true){
   if(!guard)throw fail('Пароль не установлен');
   if(!(await db(versioned,'DELETE')).length)throw fail('Обновите настройки');
   return {enabled:false}
  }
  const hash=await password35(b.password);
  if(!hash)throw fail('Пароль должен содержать от 8 до 128 символов');
  if(!(await db(guard?versioned:'bale_security35',guard?'PATCH':'POST',{user_id:me,password_hash:hash,version:randomUUID()})).length)throw fail('Обновите настройки');
  return {enabled:true}
 }

 if(op==='playlist34'){
  const owner=id(b.owner);
  const rows=await db('bale_tracks34?owner_id=eq.'+owner+'&select=id,title,slot,bale_users!inner(banned)&bale_users.banned=eq.false&order=slot.asc');
  return {tracks:rows.map(({id,title,slot})=>({id,title,slot}))}
 }
 if(op==='audio34'){
  limit('play34:'+me,180,3600000);
  const [r]=await db('bale_tracks34?id=eq.'+id(b.key)+'&select=media,bale_users!inner(banned)&bale_users.banned=eq.false');
  if(!r)throw fail('Трек недоступен',404);
  return {data:r.media}
 }
 if(op==='remove34'){
  await db('bale_tracks34?owner_id=eq.'+me+'&id=eq.'+id(b.key)+'&select=id','DELETE');
  return {}
 }
 if(op==='upload34'){
  limit('upload34:'+me,20,3600000);
  const media=String(b.data||''), title=String(b.title||'').trim().slice(0,90);
  if(!title||media.length>13981100||!/^data:audio\/(mpeg|mp4|ogg|wav|webm|aac|flac);base64,/.test(media))throw fail('Выберите аудио до 10 МБ');
  const payload=media.slice(media.indexOf(',')+1),bytes=Buffer.from(payload,'base64');
  if(bytes.length<16||bytes.length>10485760||bytes.toString('base64')!==payload)throw fail('Некорректная аудиозапись');
  const taken=await db('bale_tracks34?owner_id=eq.'+me+'&select=slot');
  const slot=[0,1,2,3,4].find(n=>!taken.some(t=>t.slot===n));
  if(slot===undefined)throw fail('В профиле уже есть пять треков');
  await db('bale_tracks34?select=id','POST',{owner_id:me,slot,title,media});
  return {slot}
 }
 if(op==='crown33'){
  if(!isAdmin(u))throw fail('Доступ только для администраторов',403);
  limit('crown:'+me,40,60000);
  const crown33=validateCrown(b.crown);
  const [target]=await db('bale_users?id=eq.'+id(b.owner)+'&banned=eq.false&select=id,crown33','PATCH',{crown33});
  if(!target)throw fail('Аккаунт не найден',404);
  return {crown:target.crown33}
 }
 if(op==='motion-get33'){
  const [item]=await db('bale_motion33?id=eq.'+id(b.key)+'&select=media,bale_users!inner(banned)&bale_users.banned=eq.false');
  if(!item)throw fail('Оформление изменилось',404);
  return {data:item.media}
 }
 if(op==='motion-set33'){
  limit('profile-video:'+me,12,3600000);
  if(!['avatar','banner'].includes(b.slot))throw fail('Неверный раздел');
  if(b.slot==='banner'&&!b.remove&&!plus35(u))throw fail('Анимированные баннеры доступны с Premium',403);
  const result=b.remove===true?{media:null,cover:null}:await motion33(b.data,b.slot);
  await db('rpc/bale_motion_set33','POST',{p_owner:me,p_slot:b.slot,p_media:result.media,p_cover:result.cover});
  const [v]=await db('bale_users?id=eq.'+me);
  return {user:self(v,s.login_number)}
 }
 if(op.startsWith('bots29-'))return studio29.handle(u,b);
 if(op==='buy29'){
  if(u.telegram_id)return pay29.quote(u,b);
  const [link]=await db('bale_numbers?profile35=eq.'+me+'&select=owner_id');
  if(!link)throw fail('Нет связи с ботом');
  const [payer]=await db('bale_users?id=eq.'+id(link.owner_id)+'&banned=eq.false');
  if(!payer)throw fail('Нет доступа',403);
  return pay29.quote(payer,b)
 }
 if(op==='admin-overview29'){if(!isAdmin(u))throw fail('Нет доступа',403);return { ...(await shop.admin(u,{action:'dashboard'})), bots:await db('bale_bots29?select=id,name,username,enabled&limit=50'), pending:await db('bale_star29?state=eq.paid&select=id,product,stars,created_at&limit=50')};}
 if(op==='gift-details29'){let [g]=await db('bale_gifts?id=eq.'+id(b.gift)+'&select=id,serial,catalog_id,owner_id,shown_on_profile,listing_price,created_at,bale_users!bale_gifts_owner_id_fkey(username,display_name)');if(!g||g.owner_id!==me&&!g.shown_on_profile&&g.listing_price==null)throw fail('Подарок недоступен',404);let [c]=await db('bale_gift_catalog?id=eq.'+catalogId26(g.catalog_id));return {gift:g,catalog:c};}
 const membership=async chat=>{const [m]=await db('bale_chat_members?chat_id=eq.'+id(chat)+'&user_id=eq.'+me);if(!m)throw fail('Нет доступа к чату',403);return m};
 if(['me','chats','messages','send'].includes(op)&&(!u.last_seen||Date.now()-Date.parse(u.last_seen)>60000)){u.last_seen=new Date().toISOString();void db('bale_users?id=eq.'+me,'PATCH',{last_seen:u.last_seen}).catch(()=>{})}if(op==='me')return {user:self(u,s.login_number)};
 if(op==='numbers26')return {numbers:await db('bale_numbers?profile35=eq.'+me+'&select=number,rarity&order=created_at.desc')};
 if(op==='contacts26')return {ids:(await db('bale_contacts26?owner_id=eq.'+me+'&select=peer_id&limit=1000')).map(x=>x.peer_id)};
 if(op==='contact26'){let other=id(b.user);if(other===me)throw fail('Некорректный контакт');if(b.add===true){let r=await db('bale_contacts26?owner_id=eq.'+me+'&peer_id=eq.'+other);if(!r.length)await db('bale_contacts26','POST',{owner_id:me,peer_id:other})}else await db('bale_contacts26?owner_id=eq.'+me+'&peer_id=eq.'+other,'DELETE');return {}}
 if(op==='create-chat31'){limit('community-create:'+me,10,3600000);const kind=b.kind,title=String(b.title||'').trim(),description=String(b.description||'').slice(0,300),priv=b.private!==false,handle=String(b.handle||'').trim().replace(/^@/,'').toLowerCase();if(!['group','channel'].includes(kind)||!title||title.length>60||(!priv&&!/^[a-z0-9_]{3,32}$/.test(handle)))throw fail('Проверьте название и username');let members=[...new Set((Array.isArray(b.members)?b.members:[]).slice(0,50).map(id))];let chat=await db('rpc/bale_create_chat31','POST',{p_actor:me,p_title:title,p_kind:kind,p_private:priv,p_handle:priv?null:handle,p_description:description,p_members:members});return {chat}}
 if(op==='find-chat31'){limit('community-find:'+me,40,60000);let q=String(b.query||'').replace(/^@/,'').trim().toLowerCase();if(!/^[a-z0-9_]{3,32}$/.test(q))throw fail('Введите username (3–32 символа)');return {chats:await db('bale_chats?kind=in.(group,channel)&private31=eq.false&username=ilike.'+encodeURIComponent('*'+q+'*')+'&select=id,title,kind,handle31:username,description31&limit=20')}}
 if(op==='join-chat31'){limit('community-join:'+me,30,60000);return {chat:await db('rpc/bale_join_chat31','POST',{p_actor:me,p_chat:id(b.chat)})}}
 const canPost31=async chat=>{await membership(chat);const [c]=await db('bale_chats?id=eq.'+id(chat)+'&select=kind,owner_id');if(c?.kind==='channel'&&c.owner_id!==me)throw fail('Только владелец может публиковать в канале',403);};
 if(op==='search26'){let q=String(b.query||'').trim().replace(/^@/,'');let n=q.replace(/\s/g,'');let rows=[];const fields='id,display_name,username,bio,avatar_path,crown33,avatar33,banner33,birthday,account32,virtual_number,share_number,share_activity,last_seen,verified,banner_path,verification_role,verified_at,premium_until';if(/^\+\d{1,12}$/.test(n)){rows=await db('bale_users?virtual_number=eq.'+encodeURIComponent(n)+'&share_number=eq.true&deleted36=eq.false&banned=eq.false&select='+fields+'&limit=10')}else if(/^[\p{L}\p{N}_ -]{1,32}$/u.test(q)){rows=await db('rpc/bale_search36?select='+fields,'POST',{p_actor:me,p_q:q,p_handle:String(b.query).trim().startsWith('@')})}return {users:rows.filter(x=>x.id!==me).map(pub)}}
 if(op==='action32'){
  let chat=id(b.chat),mid=id(b.message);await membership(chat);limit('edit:'+me,120,60000);
  let path='bale_messages?chat_id=eq.'+chat+'&id=eq.'+mid+'&deleted_at=is.null&select=id';
  if(b.action==='react'&&['😎','🥰','❤️','👍','👎','🔥','👏','😂','😢','🤝','🎉','🤯'].includes(b.emoji)){
   await db('rpc/react32','POST',{room:chat,target:mid,actor:me,emoji:b.emoji});return {}
  }
  await canPost31(chat);let patch;
  if(b.action==='edit'&&typeof b.text==='string'&&b.text.trim()&&b.text.length<=8000){
   path+='&sender_id=eq.'+me+'&attachment_kind=is.null&event_data->>kind=is.null';
   patch={body:b.text.trim(),edited32:new Date().toISOString()}
  }else if(b.action==='pin')patch={pinned32:!!b.pin};else throw fail('Проверь действие');
  if(!(await db(path,'PATCH',patch)).length)throw fail('Сообщение нельзя изменить',403);return {}
 }
 if(op==='ice32'){
  let cid=id(b.id),[call]=await db('bale_calls26?id=eq.'+cid+'&state=neq.ended&select=caller_id,callee_id');
  if(!call||![call.caller_id,call.callee_id].includes(me))throw fail('Нет доступа',403);
  if(!Array.isArray(b.list)||JSON.stringify(b.list).length>25000||!b.list.every(x=>typeof x?.candidate==='string'))throw fail('ICE');
  await db('bale_calls26?id=eq.'+cid,'PATCH',{[call.caller_id===me?'caller_ice32':'callee_ice32']:b.list});return {}
 }
 if(op==='speech32'){
  limit('speech:'+me,20,60000);
  const url=process.env.STT_URL;
  if(!url?.startsWith('https://'))throw fail('Для субтитров укажи STT_URL на сервере',503);
  let data=String(b.data||''),m=/^data:audio\/(mp4|webm|aac|wav|mpeg|ogg|x-m4a);base64,/.exec(data);
  if(!m||data.length>14000000)throw fail('Нужна аудиозапись до 10 МБ');
  let f=new FormData();f.set('file',new Blob([Buffer.from(data.slice(m[0].length),'base64')],{type:'audio/'+m[1]}),'voice.'+({'x-m4a':'m4a',mpeg:'mp3'}[m[1]]||m[1]));
  f.set('model',process.env.STT_MODEL||'whisper-1');if(['ru','en','uk'].includes(b.lang))f.set('language',b.lang);
  const res=await fetch(url,{method:'POST',body:f,headers:process.env.STT_KEY?{Authorization:'Bearer '+process.env.STT_KEY}:{},signal:AbortSignal.timeout(60000),redirect:'error'});
  let result=await res.json().catch(()=>null);if(!res.ok||!result?.text)throw fail('Речь не распознана. Проверь сервис субтитров',422);
  return {text:String(result.text).slice(0,8000)}
 }
 if(op==='delete-message26'){await membership(b.chat);await db('bale_messages?chat_id=eq.'+id(b.chat)+'&id=eq.'+id(b.message)+'&sender_id=eq.'+me,'PATCH',{deleted_at:new Date().toISOString()});return {}}
 if(op==='admin26'){if(!isAdmin(u))throw fail('Нет доступа',403);let target=id(b.owner),action=b.action;if(!['lumo','premium','ban'].includes(action)||!Number.isSafeInteger(b.value))throw fail('Некорректное действие');if(!await db('rpc/bale_manage36','POST',{p_actor:me,p_target:target,p_action:action,p_value:b.value,p_role:null}))throw fail('Действие недоступно',403);return {}}
 if(op==='admin-gift26'){if(!isAdmin(u))throw fail('Нет доступа',403);return {gift:await db('rpc/bale_buy_gift26','POST',{p_actor:me,p_recipient:id(b.owner),p_catalog:catalogId26(b.catalog),p_admin:true})}}
 if(op==='ice27'){let iceServers=[{urls:'stun:stun.l.google.com:19302'}];if(process.env.TURN_URL&&process.env.TURN_USERNAME&&process.env.TURN_PASSWORD)iceServers.push({urls:process.env.TURN_URL.split(',').map(x=>x.trim()).filter(Boolean),username:process.env.TURN_USERNAME,credential:process.env.TURN_PASSWORD});return {iceServers}}
 if(op==='story-like27'){let story=id(b.story);let [x]=await db('bale_stories26?id=eq.'+story+'&expires_at=gt.'+encodeURIComponent(new Date().toISOString())+'&select=owner_id');if(!x)throw fail('История недоступна',404);if(x.owner_id!==me&&!(await db('bale_contacts26?owner_id=eq.'+me+'&peer_id=eq.'+x.owner_id+'&select=peer_id')).length)throw fail('Нет доступа',403);if(b.like===true){let existing=await db('bale_story_likes27?story_id=eq.'+story+'&user_id=eq.'+me);if(!existing.length)await db('bale_story_likes27','POST',{story_id:story,user_id:me})}else if(b.like===false)await db('bale_story_likes27?story_id=eq.'+story+'&user_id=eq.'+me,'DELETE');let rows=await db('bale_story_likes27?story_id=eq.'+story+'&select=user_id');return {liked:rows.some(r=>r.user_id===me),count:rows.length}}
 if(op==='story-add26'){limit('story:'+me,5,3600000);let media=String(b.media||'').replace(/;codecs=[^;]*;base64,/i,';base64,'),kind=b.kind;if(media.length>7000000||!['photo','video'].includes(kind)||!(kind==='photo'?/^data:image\/(jpeg|png|webp|gif);base64,[A-Za-z0-9+/=]+$/:/^data:video\/(mp4|webm|quicktime);base64,[A-Za-z0-9+/=]+$/).test(media))throw fail('Некорректная история или больше 5 МБ');await db('bale_stories26?select=id','POST',{owner_id:me,kind,media,caption:String(b.caption||'').slice(0,200)});return {}}
 if(op==='stories26'){let contacts=(await db('bale_contacts26?owner_id=eq.'+me+'&select=peer_id&limit=100')).map(x=>x.peer_id);let rows=await db('bale_stories26?owner_id=in.('+[me,...contacts].join(',')+')&expires_at=gt.'+encodeURIComponent(new Date().toISOString())+'&order=created_at.desc&limit=10&select=id,owner_id,kind,caption,created_at');let owners=rows.length?await db('bale_users?id=in.('+[...new Set(rows.map(x=>x.owner_id))].join(',')+')&select=id,display_name,avatar_path,avatar33,crown33'):[];for(let x of rows)x.bale_users=owners.find(a=>a.id===x.owner_id);return {stories:rows.map(x=>({id:x.id,owner_id:x.owner_id,kind:x.kind,caption:x.caption,created_at:x.created_at,name:x.bale_users?.display_name,avatarMotion:x.bale_users?.avatar33,avatar:x.bale_users?.avatar_path}))}}
 if(op==='story-media26'){let story=id(b.story);let [x]=await db('bale_stories26?id=eq.'+story+'&expires_at=gt.'+encodeURIComponent(new Date().toISOString()));if(!x)throw fail('История недоступна',404);if(x.owner_id!==me&&!(await db('bale_contacts26?owner_id=eq.'+me+'&peer_id=eq.'+x.owner_id+'&select=peer_id')).length)throw fail('Нет доступа',403);return {media:x.media}}
 if(op==='call-offer26'){limit('call:'+me,10,60000);let other=id(b.user);if(other===me)throw fail('Некорректный вызов');let [p]=await db('bale_users?id=eq.'+other+'&banned=eq.false&select=id');if(!p)throw fail('Пользователь недоступен',404);let d=b.offer;if(d?.type!=='offer'||typeof d.sdp!=='string'||d.sdp.length>30000)throw fail('Некорректный сигнал');await db('rpc/bale_call_expire30','POST',{p_actor:me});let chat=await db('rpc/bale_messenger_direct','POST',{p_actor:me,p_other:other});const [call]=await db('bale_calls26','POST',{caller_id:me,callee_id:other,chat_id:id(chat),offer:d,video:b.video===true});return {call}}
 if(op==='calls26'){await db('rpc/bale_call_expire30','POST',{p_actor:me});let filter=b.id?'id=eq.'+id(b.id)+'&or=(caller_id.eq.'+me+',callee_id.eq.'+me+')':'callee_id=eq.'+me+'&state=eq.ringing&expires_at=gt.'+encodeURIComponent(new Date().toISOString());if(b.id)await db('rpc/bale_call_touch30','POST',{p_call:id(b.id),p_actor:me,p_connected:b.connected===true});let [call]=await db('bale_calls26?'+filter+'&order=created_at.desc&limit=1');if(call&&!b.id){let [caller]=await db('bale_users?id=eq.'+call.caller_id+'&banned=eq.false&select=id,display_name,username,avatar_path');if(!caller)return {call:null};call.caller=pub(caller)}return {call:call||null}}
 if(op==='call-answer26'){let d=b.answer;if(d?.type!=='answer'||typeof d.sdp!=='string'||d.sdp.length>30000)throw fail('Некорректный сигнал');let stamp=new Date().toISOString(),r=await db('bale_calls26?id=eq.'+id(b.id)+'&callee_id=eq.'+me+'&state=eq.ringing&expires_at=gt.'+encodeURIComponent(stamp),'PATCH',{answer:d,state:'active',accepted_at:stamp,callee_seen_at:stamp,expires_at:new Date(Date.now()+60000).toISOString()});if(!r.length)throw fail('Вызов завершён',409);return {}}
 if(op==='call-end26'){let result=await db('rpc/bale_call_finish30','POST',{p_call:id(b.id),p_actor:me,p_reason:b.reason==='failed'?'failed':'hangup'});return {result}}
 if(op==='packs')return {packs,enabled:enabled()};
 if(op==='checkout')return shop.quote(u,b);
 if(op==='admin')return shop.admin(u,b);
 if(op==='wallet-log')return {entries:await db('bale_wallet_log?user_id=eq.'+me+'&select=delta,reason,created_at&order=created_at.desc&limit=30')};
 if(op==='number32')throw fail('Добавьте отдельный аккаунт в настройках');
 if(op==='logout'){await db('bale_sessions?token_digest=eq.'+hash,'PATCH',{revoked_at:new Date().toISOString()});return {}}
 if(op==='profile'){const name=String(b.name||'').trim(),username=String(b.username||'').replace(/^@/,'').toLowerCase(),bio=String(b.bio||'');if(!name||name.length>60||!/^\w{3,32}$/.test(username)||bio.length>300)throw fail('Проверьте имя, username и описание');if(username==='botfather')throw fail('Системное имя');const patch={display_name:name,username,bio};
 if(b.account){
 let a=b.account,channel=null,bot=null;if(a.frame&&!plus35(u))throw fail('Украшения доступны с Premium',403);
 if(a.channel){let [v]=await db('bale_chats?id=eq.'+id(a.channel)+'&kind=eq.channel&private31=eq.false&owner_id=eq.'+me+'&select=id,title,username');if(!v)throw fail('Выбери свой публичный канал');channel=v}
 if(a.bot){let [v]=await db('bale_bots29?id=eq.'+id(a.bot)+'&owner_id=eq.'+me+'&enabled=eq.true&select=id');if(!v)throw fail('Бот недоступен');bot=v.id}
 patch.account32={frame:Number.isInteger(a.frame)&&a.frame>=0&&a.frame<=12?a.frame:plus35(u)?u.account32?.frame||0:0,surname:String(a.surname||'').slice(0,40),hidden:!!a.hidden,bot,channel};
 }
 if(b.birthday!==undefined){if(b.birthday!==null&&!/^\d{4}-\d{2}-\d{2}$/.test(b.birthday))throw fail('Некорректная дата');patch.birthday=b.birthday}if(typeof b.shareNumber==='boolean')patch.share_number=b.shareNumber;if(typeof b.shareActivity==='boolean')patch.share_activity=b.shareActivity;if(b.banner!==undefined){if(typeof b.banner!=='string'||b.banner.length>180000||!/^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(b.banner))throw fail('Некорректный баннер');patch.banner_path=b.banner;patch.banner33=null}if(b.avatar!==undefined){if(typeof b.avatar!=='string'||b.avatar.length>120000||!/^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(b.avatar))throw fail('Некорректное фото');patch.avatar_path=b.avatar;patch.avatar33=null}for(const slot of ['avatar','banner'])if(patch[slot+'33']===null){
 await db('rpc/bale_motion_set33','POST',{p_owner:me,p_slot:slot,p_media:null,p_cover:patch[slot+'_path']});delete patch[slot+'33'];delete patch[slot+'_path']}
 const [v]=await db('bale_users?id=eq.'+me,'PATCH',patch);return {user:self(v,s.login_number)}}
 if(op==='search'){const q=String(b.query||'').replace(/^@/,'').toLowerCase();if(!/^\w{3,32}$/.test(q))throw fail('Введите username');return {users:(await db('bale_users?username=ilike.'+encodeURIComponent(q)+'&banned=eq.false&select=id,display_name,username,bio,avatar_path,crown33,avatar33,banner33,birthday,account32,virtual_number,share_number,share_activity,last_seen,verified,banner_path,verification_role,verified_at,premium_until&limit=10')).map(pub)}}
 if(op==='direct'){const chat=await db('rpc/bale_messenger_direct','POST',{p_actor:me,p_other:id(b.user)});return {chat}}
 if(op==='chats'){
  const list=await db('rpc/bale_list35','POST',{p_user:me});
  return {chats:list.map(c=>c.kind==='direct'?{...c,title:c.peer?.display_name||'Чат',peer:c.peer?pub(c.peer):null}:c)}
 }
 if(op==='messages'){
  const messages=await db('rpc/bale_thread35','POST',{p_user:me,p_chat:id(b.chat)});
  if(!Array.isArray(messages))throw fail('Нет доступа к чату',403);
  return {messages}
 }
 if(op==='read-messages'){await membership(b.chat);const chat=id(b.chat);const [c]=await db('bale_chats?id=eq.'+chat+'&select=kind');if(c?.kind!=='direct')return {};const ids=[...new Set((Array.isArray(b.ids)?b.ids:[]).slice(0,100).map(id))];if(ids.length)await db('bale_messages?chat_id=eq.'+chat+'&sender_id=neq.'+me+'&read_at=is.null&deleted_at=is.null&id=in.('+ids.join(',')+')','PATCH',{read_at:new Date().toISOString()});return {}}
 if(op==='attachment'){await membership(b.chat);const [m]=await db('bale_messages?chat_id=eq.'+id(b.chat)+'&id=eq.'+id(b.message)+'&deleted_at=is.null&select=attachment_path');if(!m?.attachment_path)throw fail('Вложение не найдено',404);return {data:m.attachment_path}}
 if(op==='send-media'){await canPost31(b.chat);limit('media:'+me,12,60000);const kind=String(b.kind),data=String(b.data||'').replace(/^data:((?:video|audio)\/[a-z0-9.+-]+);[^;]*;base64,/i,'data:$1;base64,').replace(/^data:audio\/m4a;/,'data:audio/mp4;'),name=String(b.name||'file').slice(0,180),text=String(b.text||'').slice(0,8000);if(!['photo','video','file','voice','round'].includes(kind)||data.length>27962200||Buffer.byteLength(data.slice(data.indexOf(',')+1),'base64')>maxBytes||!/^data:(?:image\/(?:jpeg|png|webp|gif)|video\/(?:mp4|webm|quicktime)|audio\/(?:mpeg|ogg|webm|mp4|wav|aac|x-m4a)|application\/octet-stream);base64,[A-Za-z0-9+/=]+$/.test(data))throw fail('Файл не поддерживается или превышает лимит аккаунта');if(kind==='photo'&&!data.startsWith('data:image/'))throw fail('Некорректное фото');if(['video','round'].includes(kind)&&!data.startsWith('data:video/'))throw fail('Некорректное видео');if(kind==='voice'&&!data.startsWith('data:audio/'))throw fail('Некорректное аудио');const [message]=await db('bale_messages?select=id,sender_id,body,created_at,attachment_name,attachment_kind,event_data,read_at','POST',{chat_id:id(b.chat),sender_id:me,body:text,attachment_path:data,attachment_name:name,attachment_kind:kind,event_data:meta26(b)});delete message.attachment_path;return {message}}
 if(op==='gift-v20'){let kind=String(b.kind);if(!['lumo','premium','nft'].includes(kind))throw fail('Некорректный подарок');return {chat:await db('rpc/bale_v20_gift','POST',{p_actor:me,p_recipient:id(b.recipient),p_kind:kind,p_amount:kind==='lumo'?Number(b.amount):0,p_gift:kind==='nft'?id(b.gift):null,p_note:String(b.note||'').slice(0,300)})}}
 if(op==='verify-profile'){
  if(!isAdmin(u))throw fail('Нет доступа',403);
  const role=b.verified===true?b.role:null;
  if(role!==null&&!['admin','moderator','media'].includes(role))throw fail('Выберите роль');
  if(role==='admin'&&b.confirmAdmin!==true)throw fail('Подтвердите выдачу прав администратора');
  if(!await db('rpc/bale_manage36','POST',{p_actor:me,p_target:id(b.owner),p_action:'verified',p_value:0,p_role:role}))throw fail('Для изменения прав нужен владелец сервиса',403);
  return {}
 }
 if(op==='share-theme'){await canPost31(b.chat);const wall=String(b.wall||'');if(wall.length>600000||!/^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(wall))throw fail('Некорректные обои');const [message]=await db('bale_messages','POST',{chat_id:id(b.chat),sender_id:me,body:'Предложение обоев',event_data:{kind:'theme',wall,sender:u.display_name}});return {message}}
 if(op==='send'){await canPost31(b.chat);limit('send:'+me,60,60000);const text=String(b.text||'').trim();if(!text||text.length>8000)throw fail('Сообщение пустое или слишком длинное');const [message]=await db('bale_messages','POST',{chat_id:id(b.chat),sender_id:me,body:text,event_data:meta26(b)});return {message}}
 if(op==='public-profile'){const [v]=await db('bale_users?id=eq.'+id(b.owner)+'&banned=eq.false&select=id,display_name,username,bio,avatar_path,crown33,avatar33,banner33,birthday,account32,virtual_number,share_number,share_activity,last_seen,verified,banner_path,verification_role,verified_at,premium_until');if(!v)throw fail('Профиль не найден',404);return {user:pub(v)}}
 if(op==='gifts'){const owner=b.owner?id(b.owner):me;return {gifts:await db('bale_gifts?owner_id=eq.'+owner+(owner===me?'':'&shown_on_profile=eq.true')+'&select=id,serial,catalog_id,shown_on_profile,listing_price,created_at&order=serial.desc&limit=100')}}
 if(op==='catalog')return {items:await db('bale_gift_catalog?active=eq.true&select=id,title,collection,price,total_supply,issued_count,attributes')};
 if(op==='buy-gift'){return {gift:await db('rpc/bale_buy_gift26','POST',{p_actor:me,p_recipient:b.recipient?id(b.recipient):me,p_catalog:catalogId26(b.catalog||'pig_digger'),p_admin:false})}}
 if(op==='transfer-gift'){await db('rpc/bale_transfer_gift','POST',{p_actor:me,p_gift:id(b.gift),p_recipient:id(b.recipient)});return {}}
 if(op==='show-gift'||op==='list-gift'){let patch;if(op==='show-gift')patch={shown_on_profile:b.show===true};else{if(b.price!==null&&(!Number.isSafeInteger(b.price)||b.price<1||b.price>1e9))throw fail('Некорректная цена');patch={listing_price:b.price}}const rows=await db('bale_gifts?id=eq.'+id(b.gift)+'&owner_id=eq.'+me,'PATCH',patch);if(!rows.length)throw fail('Подарок не найден',404);return {}}
 if(op==='market')return {gifts:await db('bale_gifts?listing_price=not.is.null&select=id,owner_id,serial,listing_price,catalog_id,bale_users!bale_gifts_owner_id_fkey(username)&limit=100')};
 if(op==='buy-listing'){if(!Number.isSafeInteger(b.price)||b.price<1)throw fail('Некорректная цена');await db('rpc/bale_buy_listing','POST',{p_actor:me,p_gift:id(b.gift),p_expected_price:b.price});return {}}
 throw fail('Not found',404);
 }
}
