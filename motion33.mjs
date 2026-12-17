import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {mkdtemp,writeFile,readFile,rm,stat} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
const run=promisify(execFile);
export const maxBytes=20*1024*1024;
let busy=0;
const fail=(message,status=400)=>Object.assign(new Error(message),{status});
export function validateCrown(c){
 if(c===null)return null;
 if(!c||!['next','edge','avatar'].includes(c.position))throw fail('Выбери положение короны');
 let {position,size,x,y}=c;
 if(![size,x,y].every(Number.isInteger)||size<12||size>36||Math.abs(x)>24||Math.abs(y)>24)throw fail('Проверь размер и смещение');
 return {position,size,x,y}
}
function format(v){
 if(['GIF87a','GIF89a'].includes(v.toString('ascii',0,6)))return 'gif';
 if(v.toString('ascii',4,8)==='ftyp')return 'mov';
 if(v.readUInt32BE(0)===0x1a45dfa3)return 'matroska';
 if(v.toString('ascii',0,4)==='RIFF'&&v.toString('ascii',8,12)==='AVI ')return 'avi';
 throw fail('Выбери GIF, MP4, MOV, WebM, MKV, AVI или 3GP')
}
export async function motion33(data,slot){
 if(typeof data!=='string'||data.length>27962300)throw fail('Лимит 20 МБ');
 const split=data.indexOf(',');
 if(split<5||split>150||!/^data:[^,]*;base64$/i.test(data.slice(0,split)))throw fail('Неверный формат');
 const raw=Buffer.from(data.slice(split+1),'base64');
 if(raw.length<12||raw.length>maxBytes)throw fail('Проверь файл. Лимит 20 МБ');
 const demux=format(raw);
 if(busy>=2)throw fail('Сервер обрабатывает видео. Повтори через минуту',429);
 busy++;let dir;
 try{
  dir=await mkdtemp(join(tmpdir(),'bale-'));
  const file=join(dir,'source'),cover=join(dir,'cover.jpg'),out=join(dir,'motion.mp4');
  await writeFile(file,raw,{mode:0o600});
  const base=['-v','error','-max_alloc','134217728','-protocol_whitelist','file','-f',demux];
  const {stdout}=await run('ffprobe',[...base,'-select_streams','v:0','-show_entries','stream=width,height:format=duration','-of','json',file],{timeout:8000,killSignal:'SIGKILL'});
  const probe=JSON.parse(stdout),track=probe.streams?.[0];
  if(!track||!track.width||!track.height||track.width*track.height>9000000)throw fail('Выбери видео с разрешением до 4K');
  if(Number(probe.format?.duration)>60.05)throw fail('Для профиля выбери ролик до 60 секунд');
  const size=slot==='banner'?'800:320':'384:384';
  const filter='scale='+size+':force_original_aspect_ratio=increase,crop='+size+',setsar=1';
  const input=[...base,'-nostdin','-threads','2','-filter_threads','1','-i',file,'-map','0:v:0','-map_metadata','-1','-an','-sn','-dn'];
  await run('ffmpeg',[...input,'-vf','fps=24,'+filter+',format=yuv420p','-t','60','-c:v','libx264','-threads','2','-preset','veryfast','-crf','24','-maxrate','650k','-bufsize','1100k','-movflags','+faststart',out],{timeout:60000,killSignal:'SIGKILL'});
  if((await stat(out)).size>maxBytes)throw fail('Слишком большой результат');
  await run('ffmpeg',[...input,'-vf',filter+',scale=iw/2:ih/2','-frames:v','1','-q:v','6',cover],{timeout:9000,killSignal:'SIGKILL'});
  const thumb=await readFile(cover);
  if(thumb.length>88000)throw fail('Слишком большая обложка');
  return {cover:'data:image/jpeg;base64,'+thumb.toString('base64'),media:'data:video/mp4;base64,'+(await readFile(out)).toString('base64')}
 }catch(e){if(e.status)throw e;if(e.code==='ENOENT')throw fail('Серверу нужен FFmpeg. Обнови Dockerfile',503);
 throw fail('Не удалось прочитать видео. Попробуй MP4 H.264 или GIF',422)}
 finally{busy--;if(dir)await rm(dir,{recursive:true,force:true})}
}
