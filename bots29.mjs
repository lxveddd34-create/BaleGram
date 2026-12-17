import {randomBytes,createHash,randomUUID} from 'node:crypto';
const digest=s=>createHash('sha256').update(s).digest('hex');
const fields='id,username,name,avatar,enabled,description32,commands32';
const uuid=s=>typeof s==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(s);
export function bots29({db,fail}){
 const limits=new Map();
 function limit(k,n=20){let x=limits.get(k),now=Date.now();if(!x||x.until<now){x={until:now+60000,count:0};limits.set(k,x)}if(limits.size>10000)for(const [k,v] of limits)if(v.until<now)limits.delete(k);if(++x.count>n)throw fail('Слишком много запросов',429)}
 function validRules(v){if(!Array.isArray(v)||v.length>20)throw fail('До 20 правил');return v.map(r=>{let trigger=r.trigger,match=String(r.match||'').trim(),reply=String(r.reply||'').trim(),delay=Number(r.delay||0);if(!['any','exact'].includes(trigger)||trigger==='exact'&&(!match||match.length>150)||!reply||reply.length>4000||!Number.isInteger(delay)||delay<0||delay>3600)throw fail('Проверь блоки');return {trigger,match,reply,delay}})}
 const verifyId=x=>{if(!uuid(x))throw fail('Неверный ID');return x};
 async function handle(u,b){let me=u.id,op=b.op;
 if(op==='bots29-recent'){let rows=await db('bale_bot_messages29?user_id=eq.'+me+'&from_bot=eq.false&select=bot_id&order=created_at.desc&limit=100'),ids=[...new Set(rows.map(r=>r.bot_id))];return {bots:ids.length?await db('bale_bots29?id=in.('+ids.join(',')+')&select='+fields):[]}}
 if(op==='bots29-list'){let q=String(b.query||'').replace(/^@/,'').toLowerCase();if(q&&!/^[a-z0-9_]{1,32}$/.test(q))throw fail('Введите username');return {mine:await db('bale_bots29?owner_id=eq.'+me+'&select='+fields+',rules&limit=20'),bots:await db('bale_bots29?enabled=eq.true&select='+fields+'&limit=50'+(q?'&username=ilike.*'+q+'*':''))}}
 if(op==='bots29-create'){limit(me+'create',5);let name=String(b.name||'').trim(),username=String(b.username||'').toLowerCase().replace(/^@/,'');if(username==='botfather'||!name||name.length>60||!/^\w{3,32}$/.test(username))throw fail('Имя и username (3–32 латинских символа)');if((await db('bale_bots29?owner_id=eq.'+me+'&select=id&limit=10')).length>=10)throw fail('До 10 ботов');let token='bg_'+randomBytes(32).toString('hex');let [bot]=await db('bale_bots29','POST',{owner_id:me,name,username,token_hash:digest(token)});return {bot:{id:bot.id,name,username},token}}
 if(['bots29-save','bots29-token'].includes(op)){limit(me+'edit');let bot=verifyId(b.bot),[own]=await db('bale_bots29?id=eq.'+bot+'&owner_id=eq.'+me+'&select=id');if(!own)throw fail('Нет доступа',403);if(op==='bots29-token'){let token='bg_'+randomBytes(32).toString('hex');await db('bale_bots29?id=eq.'+bot+'&owner_id=eq.'+me,'PATCH',{token_hash:digest(token)});return {token}}let name=String(b.name||'').trim(),avatar=b.avatar;if(!name||name.length>60)throw fail('Неверное имя');if(avatar!==undefined&&avatar!==null&&(typeof avatar!=='string'||avatar.length>120000||!/^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(avatar)))throw fail('Неверная аватарка');await db('bale_bots29?id=eq.'+bot+'&owner_id=eq.'+me,'PATCH',{name,rules:validRules(b.rules),enabled:b.enabled===true,...(avatar!==undefined?{avatar}:{})});return {}}
 if(op==='bots29-manage32'){
 limit(me+'manage');let path='bale_bots29?id=eq.'+verifyId(b.bot)+'&owner_id=eq.'+me;
 if(b.remove===true){await db(path,'DELETE');return {}}
 let commands32=String(b.commands||'').split('\n').map(x=>x.trim()).filter(Boolean);
 if(commands32.length>24||commands32.some(x=>!/^\w{1,32} *- *.{1,80}$/.test(x)))throw fail('Пример команды: catalog - Каталог');
 await db(path,'PATCH',{description32:String(b.description||'').slice(0,500),commands32});return {}
 }
 if(op==='bots29-chat'){let bot=verifyId(b.bot),[v]=await db('bale_bots29?id=eq.'+bot+'&select='+fields);if(!v)throw fail('Бот не найден',404);return {bot:v,messages:(await db('bale_bot_messages29?bot_id=eq.'+bot+'&user_id=eq.'+me+'&available_at=lte.'+encodeURIComponent(new Date().toISOString())+'&order=available_at.desc,id.desc&limit=100&select=id,body,from_bot,available_at,buttons32,photo32')).reverse()}}
 if(op==='bots29-send'){limit(me+'send');let text=String(b.text||'').trim();if(!text||text.length>4000)throw fail('Введите сообщение');await db('rpc/bale_bot_send29','POST',{p_actor:me,p_bot:verifyId(b.bot),p_text:text});return {}}
 throw fail('Неизвестная команда',404)
 }
 async function external(b,token){if(!/^bg_[a-f0-9]{64}$/.test(token||''))throw fail('Недействительный токен',401);let [bot]=await db('bale_bots29?token_hash=eq.'+digest(token)+'&enabled=eq.true&select=id,owner_id,name,username');if(!bot||!(await db('bale_users?id=eq.'+bot.owner_id+'&banned=eq.false&select=id')).length)throw fail('Бот недоступен',401);limit(bot.id+'external',60);if(b.method==='getMe')return {id:bot.id,name:bot.name,username:bot.username};if(b.method==='getUpdates')return {messages:await db('bale_bot_messages29?bot_id=eq.'+bot.id+'&from_bot=eq.false&order=created_at.desc&limit=100&select=id,user_id,body,created_at')};if(['sendMessage','sendPhoto'].includes(b.method)){let user=verifyId(b.chat||b.chat_id),body=String(b.text||b.caption||(b.method==='sendPhoto'?'Фото':'')).trim();
 let buttons32=Array.isArray(b.buttons)?b.buttons.slice(0,12).map(x=>String(x).slice(0,60)).filter(Boolean):[];
 let photo32=b.method==='sendPhoto'?String(b.photo):null;
 if(photo32!==null&&(!/^https:\/\//.test(photo32)||photo32.length>1500))throw fail('Нужна HTTPS-ссылка');if(!body||body.length>4000)throw fail('Неверный текст');if(!(await db('bale_bot_messages29?bot_id=eq.'+bot.id+'&user_id=eq.'+user+'&from_bot=eq.false&select=id&limit=1')).length)throw fail('Пользователь ещё не писал боту',403);await db('bale_bot_messages29','POST',{bot_id:bot.id,user_id:user,body,from_bot:true,buttons32,photo32});return {}}throw fail('Неизвестный метод',404)}
 return {handle,external}
}
