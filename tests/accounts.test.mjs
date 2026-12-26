import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import test from 'node:test';
import worker from '../src/worker.js';

// A transactional in-memory SQLite implementation of the D1 calls used by this Worker.
function database(){
 const sqlite=new DatabaseSync(':memory:');sqlite.exec('PRAGMA foreign_keys=ON;');
 sqlite.exec(readFileSync(new URL('../migrations/0001_init.sql',import.meta.url),'utf8'));
 const db={prepare(sql){const stmt=sqlite.prepare(sql);function bind(...args){return {bind,async first(){return stmt.get(...args)||null},async all(){return {results:stmt.all(...args)}},async run(){return {meta:{changes:Number(stmt.run(...args).changes)}}}}}return bind()},async batch(statements){sqlite.exec('BEGIN');try{const results=[];for(const stmt of statements)results.push(await stmt.run());sqlite.exec('COMMIT');return results}catch(e){sqlite.exec('ROLLBACK');throw e}}};
 return {db,sqlite};
}
const origin='https://ture.example.test';
async function request(env,path,method='GET',body,cookie,ip='127.0.0.1',requestOrigin=origin){
 const response=await worker.fetch(new Request(origin+'/api'+path,{method,headers:{'Content-Type':'application/json','CF-Connecting-IP':ip,Origin:requestOrigin,...(cookie?{Cookie:cookie}:{})},body:body===undefined?undefined:JSON.stringify(body)}),env);
 return {status:response.status,body:await response.json(),cookie:response.headers.get('Set-Cookie')?.split(';')[0]};
}
const A='Admin-password-one!',B='Colleague-password-one!',C='Colleague-password-two!',D='Admin-password-two!';
test('account management with existing plan and sessions',async()=>{
 const {db,sqlite}=database(),env={DB:db,ADMIN_SETUP_KEY:'local-test-setup-secret-key-not-production'};
 const call=(...args)=>request(env,...args);
 const setup=await call('/setup','POST',{setupKey:env.ADMIN_SETUP_KEY,username:'cosmin',password:A});assert.equal(setup.status,200);const admin=setup.cookie;
 const me=await call('/me','GET',undefined,admin);assert.equal(me.body.user.role,'admin');
 const plan=(await call('/state','GET',undefined,admin)).body;plan.state.changes={'1|2027-01-03':'R','2|2027-01-07':'L'};plan.state.initialBalances={'2':{month:'2027-01',hours:42}};plan.state.usedAdjustments={'2|2027-01':5};
 assert.equal((await call('/state','PUT',plan,admin)).status,200);
 const original=(await call('/state','GET',undefined,admin)).body;
 const create=await call('/users','POST',{username:'andrei.old',password:B,workerId:3},admin);assert.equal(create.status,201,JSON.stringify(create.body));
 let list=await call('/users','GET',undefined,admin);assert.equal(list.status,200);assert.equal(list.body.users.length,2);
 const colleague=list.body.users.find(u=>u.username==='andrei.old'),self=list.body.users.find(u=>u.self);assert.equal(colleague.workerId,3);assert.equal(self.username,'cosmin');assert.deepEqual(Object.keys(colleague).sort(),['createdAt','disabled','id','role','self','username','workerId']);
 const duplicate=await call('/users','POST',{username:'another',password:B,workerId:3},admin);assert.equal(duplicate.status,409);assert.equal(sqlite.prepare('SELECT COUNT(*) n FROM users').get().n,2);
 const login=await call('/login','POST',{username:'andrei.old',password:B});assert.equal(login.status,200);const oldSession=login.cookie;
 assert.equal((await call('/users','GET',undefined,oldSession)).status,403);
 assert.equal((await call('/users/reset-password','POST',{id:self.id,password:D},oldSession)).status,403);
 assert.equal((await call('/users/reset-password','POST',{id:colleague.id,password:C},undefined)).status,401);
 assert.equal((await call('/users/reset-password','POST',{id:colleague.id,password:C},admin,'127.0.0.1','https://other.example')).status,403);
 assert.equal((await call('/users/reset-password','POST',{id:colleague.id,password:'short'},admin)).status,400);
 const beforeReset=(await call('/state','GET',undefined,admin)).body;
 assert.equal((await call('/users/reset-password','POST',{id:colleague.id,password:C},admin)).status,200);
 assert.equal((await call('/state','GET',undefined,oldSession)).status,401);
 assert.equal((await call('/login','POST',{username:'andrei.old',password:B})).status,401);
 const newLogin=await call('/login','POST',{username:'andrei.old',password:C});assert.equal(newLogin.status,200);const colleagueSession=newLogin.cookie;
 assert.deepEqual((await call('/state','GET',undefined,admin)).body,beforeReset);
 assert.equal((await call('/users/status','POST',{id:self.id,disabled:true},admin)).status,403);
 assert.equal((await call('/users/status','POST',{id:colleague.id,disabled:true},admin)).status,200);
 assert.equal((await call('/state','GET',undefined,colleagueSession)).status,401);
 assert.equal((await call('/login','POST',{username:'andrei.old',password:C})).status,401);
 assert.equal((await call('/users/status','POST',{id:colleague.id,disabled:false},admin)).status,200);
 assert.equal((await call('/login','POST',{username:'andrei.old',password:C})).status,200);
 assert.equal((await call('/users/rename','POST',{id:colleague.id,username:'cosmin'},admin)).status,409);
 assert.equal((await call('/users/rename','POST',{id:colleague.id,username:'andrei.new'},admin)).status,200);
 const renamed=(await call('/state','GET',undefined,admin)).body;assert.equal(renamed.state.assignments['andrei.new'],3);assert.equal(renamed.state.assignments['andrei.old'],undefined);assert.deepEqual(renamed.state.changes,original.state.changes);assert.deepEqual(renamed.state.initialBalances,original.state.initialBalances);assert.deepEqual(renamed.state.usedAdjustments,original.state.usedAdjustments);
 assert.equal((await call('/state','PUT',beforeReset,admin)).status,409);
 assert.equal((await call('/login','POST',{username:'andrei.old',password:C})).status,401);
 assert.equal((await call('/login','POST',{username:'andrei.new',password:C})).body.user.workerId,3);
 const adminElsewhere=(await call('/login','POST',{username:'cosmin',password:A})).cookie;
 assert.equal((await call('/users/reset-password','POST',{id:self.id,password:D},admin)).status,200);
 assert.equal((await call('/me','GET',undefined,admin)).body.user.username,'cosmin');assert.equal((await call('/me','GET',undefined,adminElsewhere)).body.user,null);
 assert.equal((await call('/login','POST',{username:'cosmin',password:A})).status,401);assert.equal((await call('/login','POST',{username:'cosmin',password:D})).status,200);
 assert.equal((await call('/password','POST',{oldPassword:D,newPassword:A},admin)).status,200);
 assert.equal((await call('/login','POST',{username:'cosmin',password:A})).status,200);
 assert.deepEqual((await call('/state','GET',undefined,admin)).body,renamed);
});

test('upgrade accepts a pre-existing admin session without touching the old plan',async()=>{
 const {db,sqlite}=database(),env={DB:db};
 const id='old-admin',raw='existing-old-admin-session';
 const tokenHash=Buffer.from(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(raw))).toString('base64url');
 sqlite.prepare('INSERT INTO users (id,username,salt,iterations,password_hash,role) VALUES(?,?,?,?,?,?)').run(id,'cosmin','legacy-salt',100000,'legacy-hash','admin');
 sqlite.prepare('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)').run(tokenHash,id,Date.now()+3600000);
 const oldState={people:['BADIU CAROL','BALAN COSMIN','DONOSE ANDREI','MIRON GABRIELA'].map((name,i)=>({id:i+1,name,active:true,group:'4'})),changes:{'2|2027-01-03':'R'},cap:40,initialBalances:{'2':{month:'2027-01',hours:42}},usedAdjustments:{}};
 const oldJson=JSON.stringify(oldState);sqlite.prepare('INSERT INTO app_state(id,version,state,updated_by) VALUES(1,9,?,?)').run(oldJson,id);
 assert.equal(sqlite.prepare("SELECT name FROM sqlite_master WHERE name='disabled_users'").get(),undefined);
 const cookie='pp_session='+raw;
 assert.equal((await request(env,'/me','GET',undefined,cookie)).body.user.username,'cosmin');
 assert.equal((await request(env,'/users/reset-password','POST',{id,password:D},cookie)).status,200);
 assert.equal(sqlite.prepare('SELECT state,version FROM app_state WHERE id=1').get().state,oldJson);
 assert.equal(sqlite.prepare('SELECT version FROM app_state WHERE id=1').get().version,9);
 assert.equal((await request(env,'/login','POST',{username:'cosmin',password:D})).status,200);
 assert.equal((await request(env,'/users','POST',{username:'carol',password:B,workerId:1},cookie)).status,201);
 const updated=JSON.parse(sqlite.prepare('SELECT state FROM app_state WHERE id=1').get().state);assert.equal(updated.assignments.carol,1);delete updated.assignments;assert.deepEqual(updated,oldState);
});
