const HEADER = {'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'};
const ok = (obj,status=200,extra={}) => new Response(JSON.stringify(obj),{status,headers:{...HEADER,...extra}});
const fail=(msg,status=400)=>ok({error:msg},status);
const bytes=(length)=>crypto.getRandomValues(new Uint8Array(length));
const b64=raw=>btoa(String.fromCharCode(...new Uint8Array(raw))).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
const fromB64=s=>Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0));
const digest=async s=>b64(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s)));
async function passwordHash(pass,salt,iterations){const material=await crypto.subtle.importKey('raw',new TextEncoder().encode(pass),'PBKDF2',false,['deriveBits']);return b64(await crypto.subtle.deriveBits({name:'PBKDF2',salt:fromB64(salt),iterations,hash:'SHA-256'},material,256))}
const same=(a,b)=>{if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;let d=0;for(let i=0;i<a.length;i++)d|=a.charCodeAt(i)^b.charCodeAt(i);return d===0};
const TOKEN_MAX=90*24*3600;const cookie=(token,age)=>`pp_session=${token||''}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${age}`;
function sessionToken(req){const match=(req.headers.get('Cookie')||'').match(/(?:^|;\s*)pp_session=([\w-]+)/);return match?.[1]||null}
async function session(req,env){const token=sessionToken(req);if(!token)return null;const tokenHash=await digest(token);const row=await env.DB.prepare('SELECT users.id,users.username,users.role,sessions.expires_at FROM sessions JOIN users ON sessions.user_id=users.id WHERE sessions.token_hash=?').bind(tokenHash).first();if(!row||row.expires_at<=Date.now())return null;return {id:row.id,username:row.username,role:row.role}}
const defaultState=()=>({people:['BADIU CAROL','BALAN COSMIN','DONOSE ANDREI','MIRON GABRIELA'].map((name,i)=>({id:i+1,name,active:true,group:'4'})),changes:{},cap:40});
function validateState(s){if(!s||typeof s!=='object'||!Array.isArray(s.people)||s.people.length!==4||!s.changes||typeof s.changes!=='object'||Array.isArray(s.changes))return null;const base=defaultState();let changeList=Object.entries(s.changes);if(changeList.length>50000)return null;const changes={};for(const [k,v] of changeList){if(!/^[1-4]\|\d{4}-\d{2}-\d{2}$/.test(k)||!['Z','N','L','E','CO','R','A'].includes(v))return null;changes[k]=v}const people=base.people.map((p,i)=>{const src=s.people.find(v=>v?.id===i+1);if(!src)throw new Error('Invalid people');return {...p,active:src.active!==false,group:['1','2','3','4','8'].includes(String(src.group))?String(src.group):'4'}});const cap=Number(s.cap);if(!Number.isFinite(cap)||cap<0||cap>100)return null;return {people,changes,cap}}
async function json(req){if(Number(req.headers.get('Content-Length')||0)>1000000)throw new Error('Fișier prea mare');return await req.json()}
function rejectCrossOrigin(req){const origin=req.headers.get('Origin');return origin&&origin!==new URL(req.url).origin}
async function handler(req,env){const path=new URL(req.url).pathname;if(!path.startsWith('/api/'))return env.ASSETS.fetch(req);if(!env.DB)return fail('Baza de date D1 nu este configurată',503);if(!['GET','POST','PUT'].includes(req.method))return fail('Metodă neacceptată',405);if(req.method!=='GET'&&rejectCrossOrigin(req))return fail('Origine neautorizată',403);
if(path==='/api/me'&&req.method==='GET'){const u=await session(req,env);if(u)return ok({user:{username:u.username,role:u.role}});const n=await env.DB.prepare('SELECT COUNT(*) AS n FROM users').first();return ok({user:null,setupNeeded:n.n===0})}
if(path==='/api/setup'&&req.method==='POST'){
 const n=await env.DB.prepare('SELECT COUNT(*) AS n FROM users').first();if(n.n>0)return fail('Administratorul este deja configurat',403);if(!env.ADMIN_SETUP_KEY||env.ADMIN_SETUP_KEY.length<24)return fail('Cheia de configurare nu este setată în Cloudflare',503);
 const b=await json(req);if(!same(b.setupKey,env.ADMIN_SETUP_KEY))return fail('Cheie de configurare invalidă',403);
 if(!/^[a-zA-Z0-9._-]{3,60}$/.test(b.username||'')||typeof b.password!=='string'||b.password.length<12||b.password.length>200)return fail('Utilizator invalid sau parola are sub 12 caractere');
 const id=crypto.randomUUID(),salt=b64(bytes(16)),iter=240000,hash=await passwordHash(b.password,salt,iter);
 try{await env.DB.prepare('INSERT INTO users (id,username,salt,iterations,password_hash,role) VALUES (?,?,?,?,?,?)').bind(id,b.username.toLowerCase(),salt,iter,hash,'admin').run()}catch{return fail('Contul a fost configurat deja',409)}
 return createSession(env,id,b.username.toLowerCase(),'admin');
}
if(path==='/api/login'&&req.method==='POST'){
 const addr=req.headers.get('CF-Connecting-IP')||'unknown';const key=await digest(addr+'|login');const now=Date.now();
 const prior=await env.DB.prepare('SELECT attempts,expires_at FROM login_limits WHERE bucket=?').bind(key).first();
 if(prior&&prior.expires_at>now&&prior.attempts>=8)return fail('Prea multe încercări. Revino peste 15 minute.',429);
 const b=await json(req);if(typeof b.username!=='string'||typeof b.password!=='string'||b.password.length>200)return fail('Date de autentificare invalide',401);
 const username=b.username.trim().toLowerCase();const user=await env.DB.prepare('SELECT * FROM users WHERE username=?').bind(username).first();
 // Compute a hash even for missing users, preventing cheap username enumeration.
 const salt=user?.salt||b64(bytes(16));const h=await passwordHash(b.password,salt,user?.iterations||240000);
 if(!user||!same(h,user.password_hash)){
 await env.DB.prepare('INSERT INTO login_limits(bucket,attempts,expires_at) VALUES(?,?,?) ON CONFLICT(bucket) DO UPDATE SET attempts=CASE WHEN expires_at<? THEN 1 ELSE attempts+1 END,expires_at=CASE WHEN expires_at<? THEN ? ELSE expires_at END').bind(key,1,now+900000,now,now,now+900000).run();
 return fail('Utilizator sau parolă incorectă',401);
 }
 await env.DB.prepare('DELETE FROM login_limits WHERE bucket=?').bind(key).run();
 return createSession(env,user.id,user.username,user.role);
}
const user=await session(req,env);if(!user)return fail('Sesiune expirată. Autentifică-te din nou.',401);
if(path==='/api/logout'&&req.method==='POST'){const token=sessionToken(req);if(token)await env.DB.prepare('DELETE FROM sessions WHERE token_hash=?').bind(await digest(token)).run();return ok({ok:true},200,{'Set-Cookie':cookie('',0)})}
if(path==='/api/state'&&req.method==='GET'){
 const record=await env.DB.prepare('SELECT version,state FROM app_state WHERE id=1').first();return ok(record?{version:record.version,state:JSON.parse(record.state)}:{version:0,state:defaultState()});
}
if(path==='/api/state'&&req.method==='PUT'){
 let b=await json(req);if(!Number.isInteger(b.version)||b.version<0)return fail('Versiune invalidă');let state;try{state=validateState(b.state)}catch{}if(!state)return fail('Date de planificare invalide');const serialized=JSON.stringify(state);if(serialized.length>950000)return fail('Planificarea depășește limita');
 let result;
 if(b.version===0){result=await env.DB.prepare('INSERT OR IGNORE INTO app_state(id,version,state,updated_by) VALUES(1,1,?,?)').bind(serialized,user.id).run()}
 else {result=await env.DB.prepare('UPDATE app_state SET state=?,version=version+1,updated_by=?,updated_at=CURRENT_TIMESTAMP WHERE id=1 AND version=?').bind(serialized,user.id,b.version).run()}
 if(result.meta?.changes!==1)return fail('Planificarea a fost modificată de alt coleg. Nu am suprascris datele.',409);
 return ok({version:b.version+1});
}
if(path==='/api/password'&&req.method==='POST'){
 const b=await json(req);if(typeof b.oldPassword!=='string'||typeof b.newPassword!=='string'||b.newPassword.length<12||b.newPassword.length>200)return fail('Parola nouă trebuie să aibă minimum 12 caractere');
 const row=await env.DB.prepare('SELECT salt,iterations,password_hash FROM users WHERE id=?').bind(user.id).first();
 const h=await passwordHash(b.oldPassword,row.salt,row.iterations);if(!same(h,row.password_hash))return fail('Parola curentă este incorectă',403);
 const salt=b64(bytes(16)),hash=await passwordHash(b.newPassword,salt,240000);
 await env.DB.prepare('UPDATE users SET salt=?,iterations=?,password_hash=? WHERE id=?').bind(salt,240000,hash,user.id).run();
 await env.DB.prepare('DELETE FROM sessions WHERE user_id=? AND token_hash!=?').bind(user.id,await digest(sessionToken(req))).run();
 return ok({ok:true});
}
if(path==='/api/users'&&req.method==='POST'){
 if(user.role!=='admin')return fail('Doar administratorul poate adăuga conturi',403);const b=await json(req);
 if(!/^[a-zA-Z0-9._-]{3,60}$/.test(b.username||'')||typeof b.password!=='string'||b.password.length<12||b.password.length>200||!['admin','user'].includes(b.role))return fail('Date invalide; parola trebuie să aibă minimum 12 caractere');
 const salt=b64(bytes(16)),hash=await passwordHash(b.password,salt,240000);
 try{await env.DB.prepare('INSERT INTO users (id,username,salt,iterations,password_hash,role) VALUES (?,?,?,?,?,?)').bind(crypto.randomUUID(),b.username.toLowerCase(),salt,240000,hash,b.role).run()}catch{return fail('Numele de utilizator există deja',409)}return ok({ok:true},201);
}
return fail('Ruta nu există',404);
}
async function createSession(env,id,username,role){const raw=b64(bytes(32)),tokenHash=await digest(raw);await env.DB.prepare('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES (?,?,?)').bind(tokenHash,id,Date.now()+TOKEN_MAX*1000).run();return ok({user:{username,role}},200,{'Set-Cookie':cookie(raw,TOKEN_MAX)})}
export default {async fetch(req,env){try{return await handler(req,env)}catch(e){console.error('API error:',e?.message);return fail('Eroare de server; încearcă din nou',500)}}};