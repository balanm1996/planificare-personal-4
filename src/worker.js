const HEADER = {'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'};
const ok = (obj,status=200,extra={}) => new Response(JSON.stringify(obj),{status,headers:{...HEADER,...extra}});
const fail=(msg,status=400)=>ok({error:msg},status);
const bytes=(length)=>crypto.getRandomValues(new Uint8Array(length));
const b64=raw=>btoa(String.fromCharCode(...new Uint8Array(raw))).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
const fromB64=s=>Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0));
const digest=async s=>b64(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s)));
async function passwordHash(pass,salt,iterations){const material=await crypto.subtle.importKey('raw',new TextEncoder().encode(pass),'PBKDF2',false,['deriveBits']);return b64(await crypto.subtle.deriveBits({name:'PBKDF2',salt:fromB64(salt),iterations,hash:'SHA-256'},material,256))}
const same=(a,b)=>{if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;let d=0;for(let i=0;i<a.length;i++)d|=a.charCodeAt(i)^b.charCodeAt(i);return d===0};
const usernameValid=name=>typeof name==='string'&&/^[a-z0-9._-]{3,60}$/.test(name)&&!['__proto__','constructor','prototype'].includes(name);
const newPassValid=pass=>typeof pass==='string'&&pass.length>=12&&pass.length<=200;
const hashIterations=100000;
const accessSchema=new WeakMap();
// Additive and idempotent: existing Cloudflare deployments need no manual migration.
async function ensureAccessSchema(db){let pending=accessSchema.get(db);if(!pending){pending=db.prepare('CREATE TABLE IF NOT EXISTS disabled_users (user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE)').run();accessSchema.set(db,pending)}try{await pending}catch(e){accessSchema.delete(db);throw e}}
const TOKEN_MAX=90*24*3600;const cookie=(token,age)=>`pp_session=${token||''}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${age}`;
function sessionToken(req){const match=(req.headers.get('Cookie')||'').match(/(?:^|;\s*)pp_session=([\w-]+)/);return match?.[1]||null}
async function session(req,env){const token=sessionToken(req);if(!token)return null;const tokenHash=await digest(token);const row=await env.DB.prepare('SELECT users.id,users.username,users.role,sessions.expires_at FROM sessions JOIN users ON sessions.user_id=users.id WHERE sessions.token_hash=? AND NOT EXISTS (SELECT 1 FROM disabled_users WHERE user_id=users.id)').bind(tokenHash).first();if(!row||row.expires_at<=Date.now())return null;return {id:row.id,username:row.username,role:row.role}}
const defaultState=()=>({people:['BADIU CAROL','BALAN COSMIN','DONOSE ANDREI','MIRON GABRIELA'].map((name,i)=>({id:i+1,name,active:true,group:'4'})),changes:{},cap:40,initialBalances:{},usedAdjustments:{},assignments:{}});
function validateState(s){if(!s||typeof s!=='object'||!Array.isArray(s.people)||s.people.length!==4||!s.changes||typeof s.changes!=='object'||Array.isArray(s.changes))return null;const base=defaultState();let changeList=Object.entries(s.changes);if(changeList.length>50000)return null;const changes={};for(const [k,v] of changeList){if(!/^[1-4]\|\d{4}-\d{2}-\d{2}$/.test(k)||!['Z','N','L','E','CO','R','A'].includes(v))return null;changes[k]=v}const people=base.people.map((p,i)=>{const src=s.people.find(v=>v?.id===i+1);if(!src)throw new Error('Invalid people');return {...p,active:src.active!==false,group:['1','2','3','4','8'].includes(String(src.group))?String(src.group):'4'}});const cap=Number(s.cap);if(!Number.isFinite(cap)||cap<0||cap>100)return null;const initialBalances={};for(const [id,val] of Object.entries(s.initialBalances||{})){if(!/^[1-4]$/.test(id)||!val||typeof val!=='object'||!/^20\d\d-(0[1-9]|1[0-2])$/.test(String(val.month))||!Number.isFinite(Number(val.hours))||Number(val.hours)<0||Number(val.hours)>100000)return null;initialBalances[id]={month:String(val.month),hours:Number(val.hours)}}
const usedAdjustments={};for(const [key,val] of Object.entries(s.usedAdjustments||{})){if(!/^[1-4]\|20\d\d-(0[1-9]|1[0-2])$/.test(key)||!Number.isFinite(Number(val))||Number(val)<0||Number(val)>100000)return null;usedAdjustments[key]=Number(val)}
const assignments={};for(const [name,id] of Object.entries(s.assignments||{})){if(!/^[a-z0-9._-]{3,60}$/.test(name)||![1,2,3,4].includes(Number(id)))return null;assignments[name]=Number(id)}
return {people,changes,cap,initialBalances,usedAdjustments,assignments}}
async function json(req){if(Number(req.headers.get('Content-Length')||0)>1000000)throw new Error('Fișier prea mare');return await req.json()}
function rejectCrossOrigin(req){const origin=req.headers.get('Origin');return origin&&origin!==new URL(req.url).origin}
async function handler(req,env){const path=new URL(req.url).pathname;if(!path.startsWith('/api/'))return env.ASSETS.fetch(req);if(!env.DB)return fail('Baza de date D1 nu este configurată',503);if(!['GET','POST','PUT'].includes(req.method))return fail('Metodă neacceptată',405);if(req.method!=='GET'&&rejectCrossOrigin(req))return fail('Origine neautorizată',403);
await ensureAccessSchema(env.DB);
if(path==='/api/me'&&req.method==='GET'){const u=await session(req,env);if(u)return ok({user:{username:u.username,role:u.role,workerId:u.role==='admin'?2:(await assignedWorker(env,u.username))}});const n=await env.DB.prepare('SELECT COUNT(*) AS n FROM users').first();return ok({user:null,setupNeeded:n.n===0})}
if(path==='/api/setup'&&req.method==='POST'){
 const n=await env.DB.prepare('SELECT COUNT(*) AS n FROM users').first();if(n.n>0)return fail('Administratorul este deja configurat',403);if(!env.ADMIN_SETUP_KEY||env.ADMIN_SETUP_KEY.length<24)return fail('Cheia de configurare nu este setată în Cloudflare',503);
 const b=await json(req);if(!same(b.setupKey,env.ADMIN_SETUP_KEY))return fail('Cheie de configurare invalidă',403);
 if(!usernameValid(String(b.username||'').trim().toLowerCase())||!newPassValid(b.password))return fail('Utilizator invalid sau parola are sub 12 caractere');
 const id=crypto.randomUUID(),salt=b64(bytes(16)),iter=100000,hash=await passwordHash(b.password,salt,iter);
 try{await env.DB.prepare('INSERT INTO users (id,username,salt,iterations,password_hash,role) VALUES (?,?,?,?,?,?)').bind(id,b.username.trim().toLowerCase(),salt,iter,hash,'admin').run()}catch{return fail('Contul a fost configurat deja',409)}
 return createSession(env,id,b.username.trim().toLowerCase(),'admin');
}
if(path==='/api/login'&&req.method==='POST'){
 const addr=req.headers.get('CF-Connecting-IP')||'unknown';const key=await digest(addr+'|login');const now=Date.now();
 const prior=await env.DB.prepare('SELECT attempts,expires_at FROM login_limits WHERE bucket=?').bind(key).first();
 if(prior&&prior.expires_at>now&&prior.attempts>=8)return fail('Prea multe încercări. Revino peste 15 minute.',429);
 const b=await json(req);if(typeof b.username!=='string'||typeof b.password!=='string'||b.password.length>200)return fail('Date de autentificare invalide',401);
 const username=b.username.trim().toLowerCase();const user=await env.DB.prepare('SELECT users.*, EXISTS(SELECT 1 FROM disabled_users WHERE user_id=users.id) AS disabled FROM users WHERE username=?').bind(username).first();
 // Compute a hash even for missing users, preventing cheap username enumeration.
 const salt=user?.salt||b64(bytes(16));const h=await passwordHash(b.password,salt,user?.iterations||100000);
 if(!user||!same(h,user.password_hash)||user.disabled){
 await env.DB.prepare('INSERT INTO login_limits(bucket,attempts,expires_at) VALUES(?,?,?) ON CONFLICT(bucket) DO UPDATE SET attempts=CASE WHEN expires_at<? THEN 1 ELSE attempts+1 END,expires_at=CASE WHEN expires_at<? THEN ? ELSE expires_at END').bind(key,1,now+900000,now,now,now+900000).run();
 return fail('Utilizator sau parolă incorectă',401);
 }
 await env.DB.prepare('DELETE FROM login_limits WHERE bucket=?').bind(key).run();
 return createSession(env,user.id,user.username,user.role,user.password_hash);
}
const user=await session(req,env);if(!user)return fail('Sesiune expirată. Autentifică-te din nou.',401);
if(path==='/api/logout'&&req.method==='POST'){const token=sessionToken(req);if(token)await env.DB.prepare('DELETE FROM sessions WHERE token_hash=?').bind(await digest(token)).run();return ok({ok:true},200,{'Set-Cookie':cookie('',0)})}
if(path==='/api/state'&&req.method==='GET'){
 const record=await env.DB.prepare('SELECT version,state FROM app_state WHERE id=1').first();return ok(record?{version:record.version,state:JSON.parse(record.state)}:{version:0,state:defaultState()});
}
if(path==='/api/state'&&req.method==='PUT'){
 let b=await json(req);if(!Number.isInteger(b.version)||b.version<0)return fail('Versiune invalidă');let state;try{state=validateState(b.state)}catch{}if(!state)return fail('Date de planificare invalide');
 if(user.role!=='admin'){
  const prevRow=await env.DB.prepare('SELECT state FROM app_state WHERE id=1').first();
  const previous=prevRow?validateState(JSON.parse(prevRow.state)):defaultState();
  const own=Number(previous.assignments?.[user.username]);
  if(![1,2,3,4].includes(own))return fail('Contul nu este asociat unui lucrător. Solicită asocierea administratorului.',403);
  if(JSON.stringify(state.people)!==JSON.stringify(previous.people)||state.cap!==previous.cap||JSON.stringify(state.assignments)!==JSON.stringify(previous.assignments))return fail('Nu ai drepturi pentru setările comune.',403);
  for(const key of new Set([...Object.keys(previous.changes),...Object.keys(state.changes)])){
   if(!key.startsWith(own+'|')&&previous.changes[key]!==state.changes[key])return fail('Poți modifica doar programul tău.',403);
  }
  for(const id of ['1','2','3','4'])if(Number(id)!==own&&JSON.stringify(state.initialBalances[id]||null)!==JSON.stringify(previous.initialBalances[id]||null))return fail('Poți modifica doar soldul tău.',403);
  for(const key of new Set([...Object.keys(previous.usedAdjustments),...Object.keys(state.usedAdjustments)]))if(!key.startsWith(own+'|')&&previous.usedAdjustments[key]!==state.usedAdjustments[key])return fail('Poți modifica doar orele tale.',403);
 }
 const serialized=JSON.stringify(state);if(serialized.length>950000)return fail('Planificarea depășește limita');
 let result;
 if(b.version===0){result=await env.DB.prepare('INSERT OR IGNORE INTO app_state(id,version,state,updated_by) VALUES(1,1,?,?)').bind(serialized,user.id).run()}
 else {result=await env.DB.prepare('UPDATE app_state SET state=?,version=version+1,updated_by=?,updated_at=CURRENT_TIMESTAMP WHERE id=1 AND version=?').bind(serialized,user.id,b.version).run()}
 if(result.meta?.changes!==1)return fail('Planificarea a fost modificată de alt coleg. Nu am suprascris datele.',409);
 return ok({version:b.version+1});
}
if(path==='/api/password'&&req.method==='POST'){
 const b=await json(req);if(typeof b.oldPassword!=='string'||b.oldPassword.length>200||!newPassValid(b.newPassword))return fail('Parola nouă trebuie să aibă minimum 12 caractere');
 const row=await env.DB.prepare('SELECT salt,iterations,password_hash FROM users WHERE id=?').bind(user.id).first();
 const h=await passwordHash(b.oldPassword,row.salt,row.iterations);if(!same(h,row.password_hash))return fail('Parola curentă este incorectă',403);
 const salt=b64(bytes(16)),hash=await passwordHash(b.newPassword,salt,100000);
 const results=await env.DB.batch([env.DB.prepare('UPDATE users SET salt=?,iterations=?,password_hash=? WHERE id=? AND password_hash=?').bind(salt,hashIterations,hash,user.id,row.password_hash),env.DB.prepare('DELETE FROM sessions WHERE user_id=? AND token_hash!=? AND EXISTS (SELECT 1 FROM users WHERE id=? AND password_hash=?)').bind(user.id,await digest(sessionToken(req)),user.id,hash)]);
 if(results[0].meta?.changes!==1)return fail('Parola s-a schimbat între timp. Reîncearcă.',409);
 return ok({ok:true});
}
// Account administration is available only to an authenticated administrator.
if(path==='/api/users'||path.startsWith('/api/users/')){
 if(user.role!=='admin')return fail('Doar administratorul poate administra conturi.',403);
 if(path==='/api/users'&&req.method==='GET'){
  const rows=await env.DB.prepare('SELECT users.id,username,role,created_at,EXISTS(SELECT 1 FROM disabled_users WHERE user_id=users.id) AS disabled FROM users ORDER BY role,username').all();
  const record=await env.DB.prepare('SELECT state FROM app_state WHERE id=1').first();
  const assignments=record?JSON.parse(record.state).assignments||{}:{};
  return ok({users:rows.results.map(r=>({id:r.id,username:r.username,role:r.role,createdAt:r.created_at,disabled:!!r.disabled,workerId:r.role==='admin'?2:(Object.hasOwn(assignments,r.username)?Number(assignments[r.username]):null),self:r.id===user.id})),assignments});
 }
 if(req.method!=='POST')return fail('Metodă neacceptată',405);
 const b=await json(req);
 if(path==='/api/users'){
  const username=String(b.username||'').trim().toLowerCase(),workerId=Number(b.workerId);
  if(!usernameValid(username)||!newPassValid(b.password)||![1,2,3,4].includes(workerId))return fail('Completează numele, parola (12–200 caractere) și lucrătorul asociat.');
  const id=crypto.randomUUID(),salt=b64(bytes(16)),hash=await passwordHash(b.password,salt,hashIterations),assignmentPath=`$.assignments."${username}"`;
  // Conditional statements run in one D1 transaction, with no replacement of the plan.
  try{
   const results=await env.DB.batch([
    env.DB.prepare('INSERT OR IGNORE INTO app_state(id,version,state,updated_by) VALUES(1,1,?,?)').bind(JSON.stringify(defaultState()),user.id),
    env.DB.prepare(`INSERT INTO users (id,username,salt,iterations,password_hash,role) SELECT ?,?,?,?,?, 'user' WHERE NOT EXISTS (SELECT 1 FROM app_state,json_each(app_state.state,'$.assignments') WHERE app_state.id=1 AND (key=? OR CAST(value AS INTEGER)=?))`).bind(id,username,salt,hashIterations,hash,username,workerId),
    env.DB.prepare(`UPDATE app_state SET state=json_set(state,'$.assignments',COALESCE(json_extract(state,'$.assignments'),json('{}')),?,?),version=version+1,updated_by=?,updated_at=CURRENT_TIMESTAMP WHERE id=1 AND EXISTS (SELECT 1 FROM users WHERE id=?)`).bind(assignmentPath,workerId,user.id,id)
   ]);
   if(results[1].meta?.changes!==1)return fail('Lucrătorul sau utilizatorul este deja asociat unui cont.',409);
  }catch(e){if(/UNIQUE|constraint/i.test(e.message||''))return fail('Numele utilizatorului există deja.',409);throw e}
  return ok({ok:true},201);
 }
 const target=typeof b.id==='string'&&b.id.length<=100?await env.DB.prepare('SELECT id,username,role FROM users WHERE id=?').bind(b.id).first():null;
 if(!target)return fail('Contul nu există.',404);
 if(path==='/api/users/reset-password'){
  if(!newPassValid(b.password))return fail('Parola nouă trebuie să aibă 12–200 caractere.');
  const salt=b64(bytes(16)),hash=await passwordHash(b.password,salt,hashIterations);
  const invalidate=target.id===user.id?env.DB.prepare('DELETE FROM sessions WHERE user_id=? AND token_hash!=?').bind(target.id,await digest(sessionToken(req))):env.DB.prepare('DELETE FROM sessions WHERE user_id=?').bind(target.id);
  await env.DB.batch([env.DB.prepare('UPDATE users SET salt=?,iterations=?,password_hash=? WHERE id=?').bind(salt,hashIterations,hash,target.id),invalidate]);
  return ok({ok:true});
 }
 if(path==='/api/users/status'){
  if(typeof b.disabled!=='boolean')return fail('Stare invalidă.');
  if(target.role==='admin')return fail('Conturile de administrator nu pot fi dezactivate.',403);
  if(b.disabled)await env.DB.batch([env.DB.prepare('INSERT OR IGNORE INTO disabled_users(user_id) VALUES(?)').bind(target.id),env.DB.prepare('DELETE FROM sessions WHERE user_id=?').bind(target.id)]);
  else await env.DB.prepare('DELETE FROM disabled_users WHERE user_id=?').bind(target.id).run();
  return ok({ok:true});
 }
 if(path==='/api/users/rename'){
  const username=String(b.username||'').trim().toLowerCase();
  if(!usernameValid(username))return fail('Numele trebuie să aibă 3–60 caractere: litere, cifre, punct, cratimă sau underscore.');
  if(username===target.username)return ok({ok:true,username});
  const oldPath=`$.assignments."${target.username}"`,newPath=`$.assignments."${username}"`;
  try{
   const results=await env.DB.batch([
    env.DB.prepare('UPDATE users SET username=? WHERE id=? AND username=? AND NOT EXISTS (SELECT 1 FROM app_state WHERE id=1 AND json_type(state,?) IS NOT NULL)').bind(username,target.id,target.username,newPath),
    env.DB.prepare('UPDATE app_state SET state=json_remove(json_set(state,?,json_extract(state,?)),?),version=version+1,updated_by=?,updated_at=CURRENT_TIMESTAMP WHERE id=1 AND json_type(state,?) IS NOT NULL AND EXISTS (SELECT 1 FROM users WHERE id=? AND username=?)').bind(newPath,oldPath,oldPath,user.id,oldPath,target.id,username)
   ]);
   if(results[0].meta?.changes!==1)return fail('Numele este deja asociat sau contul a fost modificat simultan.',409);
  }catch(e){if(/UNIQUE|constraint/i.test(e.message||''))return fail('Numele utilizatorului există deja.',409);throw e}
  return ok({ok:true,username});
 }
 return fail('Ruta nu există',404);
}
if(path==='/api/assign'&&req.method==='POST'){
 if(user.role!=='admin')return fail('Acces interzis',403);
 const b=await json(req),username=String(b.username||'').trim().toLowerCase(),workerId=Number(b.workerId);
 if(!usernameValid(username)||![1,2,3,4].includes(workerId))return fail('Asociere invalidă');
 const exists=await env.DB.prepare('SELECT username,role FROM users WHERE username=?').bind(username).first();
 if(!exists||exists.role==='admin')return fail('Contul nu poate fi asociat',400);
 const record=await env.DB.prepare('SELECT version,state FROM app_state WHERE id=1').first();
 const state=record?validateState(JSON.parse(record.state)):defaultState();
 if(!state)return fail('Date invalide',400);
 if(Object.entries(state.assignments).some(([u,id])=>u!==username&&Number(id)===workerId))return fail('Lucrător asociat deja altui cont',409);
 state.assignments[username]=workerId;
 const result=record?await env.DB.prepare('UPDATE app_state SET state=?,version=version+1,updated_by=? WHERE id=1 AND version=?').bind(JSON.stringify(state),user.id,record.version).run():await env.DB.prepare('INSERT OR IGNORE INTO app_state(id,version,state,updated_by) VALUES (1,1,?,?)').bind(JSON.stringify(state),user.id).run();
 if(result.meta?.changes!==1)return fail('Datele s-au schimbat. Reîncearcă.',409);
 return ok({ok:true});
}

return fail('Ruta nu există',404);
}
async function assignedWorker(env,username){const row=await env.DB.prepare('SELECT state FROM app_state WHERE id=1').first();if(!row)return null;try{return Number(JSON.parse(row.state).assignments?.[username])||null}catch{return null}}
async function createSession(env,id,username,role,expectedHash=null){
 const raw=b64(bytes(32)),tokenHash=await digest(raw),expires=Date.now()+TOKEN_MAX*1000;
 const result=expectedHash===null?await env.DB.prepare('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES (?,?,?)').bind(tokenHash,id,expires).run():await env.DB.prepare('INSERT INTO sessions(token_hash,user_id,expires_at) SELECT ?,id,? FROM users WHERE id=? AND password_hash=? AND NOT EXISTS (SELECT 1 FROM disabled_users WHERE user_id=users.id)').bind(tokenHash,expires,id,expectedHash).run();
 if(result.meta?.changes!==1)return fail('Datele contului au fost modificate. Autentifică-te din nou.',401);
 return ok({user:{username,role,workerId:role==='admin'?2:(await assignedWorker(env,username))}},200,{'Set-Cookie':cookie(raw,TOKEN_MAX)})
}
export default {async fetch(req,env){try{return await handler(req,env)}catch(e){console.error('API error:',e?.message);return fail('Eroare de server; încearcă din nou',500)}}};
