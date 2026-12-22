'use strict';
const crypto=require('node:crypto');
const {OAuth2Client}=require('google-auth-library');
const {isIP}=require('node:net');
const {escapeHTML,renderPortal,renderAcceptance}=require('./portal');
const {sendAcceptance,mailConfigured}=require('./mailer');
const sha=v=>crypto.createHash('sha256').update(v).digest();
const rand=()=>crypto.randomBytes(32).toString('base64url');
const safeEmail=s=>typeof s==='string'?s.trim().toLowerCase():'';
function policy(n){return n>40?{permanent:true,days:0}:n>30?{permanent:false,days:30}:n>20?{permanent:false,days:7}:n>10?{permanent:false,days:1}:{permanent:false,days:0};}
const origin=process.env.PUBLIC_ORIGIN||'https://iran-law-office-staging.up.railway.app';
const adminEmail=safeEmail(process.env.LAW_ADMIN_EMAIL);
const adminSub=process.env.LAW_ADMIN_GOOGLE_SUB||'';
const verifiedGmail=p=>p?.email_verified===true&&/^[a-z0-9._%+-]+@gmail\.com$/i.test(safeEmail(p.email))&&typeof p.sub==='string'&&p.sub.length>0&&p.sub.length<=255;
function profile(payload){const name=typeof payload.name==='string'?Array.from(payload.name.replace(/[\u0000-\u001f\u007f]/g,'').trim()).slice(0,150).join(''):null;let picture=null;try{const u=new URL(payload.picture);if(u.protocol==='https:'&&/^lh[3-6]\.googleusercontent\.com$/.test(u.hostname)&&!u.username&&!u.password&&!u.port&&u.href.length<=1024)picture=u.href;}catch{}return {name:name||null,picture};}
function rejectionPolicy(n){return n>=5?{permanent:true,days:0}:{permanent:false,days:n*10};}
const enabled=process.env.LAW_AUTH_ENABLED==='true'&&/^[a-z0-9._%+-]+@gmail\.com$/i.test(adminEmail)&&!!process.env.GOOGLE_CLIENT_ID&&!!process.env.GOOGLE_CLIENT_SECRET&&!!process.env.AUTH_STATE_SECRET&&process.env.AUTH_STATE_SECRET.length>=32&&origin.startsWith('https://');
const oauth=()=>new OAuth2Client(process.env.GOOGLE_CLIENT_ID,process.env.GOOGLE_CLIENT_SECRET,origin+'/oauth/google/callback');
const cookieName='__Host-law_session',stateCookie='__Host-law_oauth';
function cookie(name,value,age){return name+'='+value+'; Path=/; Max-Age='+age+'; Secure; HttpOnly; SameSite=Lax';}
function cookies(req){return Object.fromEntries(String(req.headers.cookie||'').split(';').map(s=>s.trim().split(/=(.*)/s).slice(0,2)).filter(a=>a.length===2));}
function stateToken(data){const body=Buffer.from(JSON.stringify(data)).toString('base64url');const sig=crypto.createHmac('sha256',process.env.AUTH_STATE_SECRET).update(body).digest('base64url');return body+'.'+sig;}
function readState(v){if(typeof v!=='string'||v.length>1500)return null;const [body,sig,extra]=v.split('.');if(!body||!sig||extra)return null;const actual=Buffer.from(crypto.createHmac('sha256',process.env.AUTH_STATE_SECRET).update(body).digest('base64url'));const got=Buffer.from(sig);if(actual.length!==got.length||!crypto.timingSafeEqual(actual,got))return null;try{const d=JSON.parse(Buffer.from(body,'base64url').toString('utf8'));return d.expires>Date.now()?d:null;}catch{return null;}}
function reply(res,headers,status,body,type='text/html; charset=utf-8',extra={}){res.writeHead(status,{...headers,'Cache-Control':'private, no-store','Content-Type':type,...extra});res.end(body);}
function redirect(res,headers,location,extra={}){res.writeHead(303,{...headers,'Cache-Control':'no-store',Location:location,...extra});res.end();}
async function bodyParams(req){if(!String(req.headers['content-type']||'').startsWith('application/x-www-form-urlencoded'))throw new Error('invalid content type');if(Number(req.headers['content-length']||0)>8192)throw new Error('too large');let n=0;const chunks=[];for await(const chunk of req){n+=chunk.length;if(n>8192)throw new Error('request too large');chunks.push(chunk);}const text=Buffer.concat(chunks).toString('utf8');return new URLSearchParams(text);}
const okOrigin=req=>req.headers.origin===origin;
async function audit(db,type,outcome,actor=null,target=null){await db.query('INSERT INTO audit_events(actor_id,target_user_id,event_type,outcome) VALUES($1,$2,$3,$4)',[actor,target,type,outcome]);}
async function authRate(db,req,adminPath=false){
 const ip=String(req.headers['x-real-ip']||req.socket?.remoteAddress||'unknown');
 const normalized=isIP(ip)?ip:'unknown';
 const key=crypto.createHmac('sha256',process.env.AUTH_STATE_SECRET).update(normalized).digest('hex');
 const c=await db.connect();try{
 await c.query('BEGIN');
 await c.query("SELECT pg_advisory_xact_lock(774812039)");
 await c.query("DELETE FROM auth_rate_windows WHERE window_start<now()-interval '10 minutes'");
 const count=await c.query("SELECT count(*)::int AS n FROM auth_rate_windows");
 if(count.rows[0].n>=2000){await c.query('COMMIT');return false;}
 async function hit(id,max){const r=await c.query("INSERT INTO auth_rate_windows(id,window_start,hits) VALUES($1,now(),1) ON CONFLICT(id) DO UPDATE SET hits=CASE WHEN auth_rate_windows.window_start<now()-interval '5 minutes' THEN 1 ELSE least(auth_rate_windows.hits+1,$2+1) END,window_start=CASE WHEN auth_rate_windows.window_start<now()-interval '5 minutes' THEN now() ELSE auth_rate_windows.window_start END RETURNING hits",[id,max]);return r.rows[0].hits<=max;}
 const perIp=await hit('ip:'+(adminPath?'admin:':'client:')+key,12);
 const global=perIp&&await hit(adminPath?'admin-global':'google-oauth-global',adminPath?80:400);
 await c.query('COMMIT');return perIp&&global;
 }catch(e){await c.query('ROLLBACK').catch(()=>{});throw e;}finally{c.release();}
}
async function currentUser(pool,req){const raw=cookies(req)[cookieName];if(!raw||!/^[A-Za-z0-9_-]{43}$/.test(raw))return null;const q=await pool.query("SELECT u.id,u.email,u.google_sub,u.role,u.status,u.quota_bytes,u.approved_at,u.profile_name,u.profile_picture,u.profile_updated_at,u.rejection_count,u.rejection_until FROM user_sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.revoked_at IS NULL AND s.expires_at>now() AND u.status<>'suspended' AND (u.rejection_until IS NULL OR u.rejection_until<=now())",[sha(raw)]);const u=q.rows[0];if(u?.role==='admin'&&(u.email!==adminEmail||(adminSub&&u.google_sub!==adminSub)))return null;return u||null;}
async function registerAttempt(db,email){
 await db.query('INSERT INTO registration_limits(email) VALUES($1) ON CONFLICT DO NOTHING',[email]);
 const q=await db.query('SELECT * FROM registration_limits WHERE email=$1 FOR UPDATE',[email]);
 const row=q.rows[0];if(row.permanently_blocked)return {allowed:false,permanent:true,changed:false};
 const n=Math.min(41,row.attempts+1);const p=policy(n);
 const blocked=!!row.blocked_until&&new Date(row.blocked_until)>new Date();
 const crossed=[11,21,31].includes(n);
 const until=crossed?new Date(Date.now()+p.days*86400000):row.blocked_until;
 await db.query('UPDATE registration_limits SET attempts=$2,blocked_until=$3,permanently_blocked=$4,updated_at=now() WHERE email=$1',[email,n,until,p.permanent]);
 return {allowed:!p.permanent&&!blocked&&!crossed,permanent:p.permanent,until,changed:true};
}
async function acceptIdentity(pool,payload){const email=safeEmail(payload.email);if(!verifiedGmail(payload)||email.length>254)throw new Error('identity rejected');const client=await pool.connect();try{await client.query('BEGIN');await client.query("SELECT pg_advisory_xact_lock(774812038)");let q=await client.query('SELECT * FROM users WHERE google_sub=$1 OR email=$2 FOR UPDATE',[payload.sub,email]);let u=q.rows[0];if(q.rowCount>1||(u&&(u.email!==email||u.google_sub!==payload.sub)))throw new Error('identity mismatch');
 if(!u){
  const isAdmin=email===adminEmail;if(isAdmin&&adminSub&&payload.sub!==adminSub)throw new Error('admin identity mismatch');
  if(!isAdmin){const l=await client.query('SELECT permanently_blocked,blocked_until FROM registration_limits WHERE email=$1',[email]);if(l.rows[0]?.permanently_blocked||new Date(l.rows[0]?.blocked_until||0)>new Date()){await client.query('COMMIT');return {blocked:true};}await client.query("UPDATE users SET status='rejected',quota_bytes=0 WHERE role='client' AND status IN ('pending','approved') AND created_at<now()-interval '30 days'");const count=await client.query("SELECT count(*) FILTER(WHERE status IN ('pending','approved'))::int AS pending,count(*)::int AS total FROM users WHERE role='client'");if(count.rows[0].pending>=500||count.rows[0].total>=2000){await client.query('COMMIT');return {blocked:true};}}
  q=await client.query("INSERT INTO users(email,google_sub,role,status,email_verified_at,quota_bytes) VALUES($1,$2,$3,$4,now(),0) RETURNING *",[email,payload.sub,isAdmin?'admin':'client',isAdmin?'active':'unrequested']);u=q.rows[0];await audit(client,isAdmin?'admin_authenticated':'account_created','success',u.id,u.id);
 }
 if(u.status==='suspended'||new Date(u.rejection_until||0)>new Date()){await client.query('COMMIT');return {blocked:true};}
 if(u.role==='admin'&&(u.email!==adminEmail||(adminSub&&u.google_sub!==adminSub)))throw new Error('admin identity mismatch');
 const pr=profile(payload);await client.query('UPDATE users SET profile_name=$2,profile_picture=$3,profile_updated_at=now() WHERE id=$1',[u.id,pr.name,pr.picture]);
 await client.query('DELETE FROM user_sessions WHERE user_id=$1 AND (expires_at<=now() OR revoked_at IS NOT NULL)',[u.id]);const token=rand();const hours=u.role==='admin'?2:12;await client.query("INSERT INTO user_sessions(user_id,token_hash,expires_at) VALUES($1,$2,now()+$3*interval '1 hour')",[u.id,sha(token),hours]);
 await client.query('COMMIT');return {token,hours};
 }catch(e){await client.query('ROLLBACK').catch(()=>{});throw e;}finally{client.release();}}
async function handle(pool,req,res,headers,url,options={}){
 const p=url.pathname, m=req.method;
 if(!['/portal','/oauth/google','/oauth/admin','/oauth/google/callback','/auth/logout','/admin/approve','/admin/reject','/account/accept','/account/request'].includes(p))return false;
 const send=(status,html,extra={})=>{reply(res,headers,status,html,'text/html; charset=utf-8',extra);return true;};
 const go=(dest,extra={})=>{redirect(res,headers,dest,extra);return true;};
 if((p==='/oauth/google'||p==='/oauth/admin')&&m==='GET'){
  if(!enabled)return send(503,renderPortal({enabled:false,notice:'ورود هنوز تنظیم نشده است.'}));
  if(!await authRate(pool,req,p==='/oauth/admin'))return send(429,renderPortal({enabled:true,notice:'تعداد درخواست‌ها زیاد است. چند دقیقه دیگر امتحان کنید.'}));
  const state=rand(),verifier=rand(),nonce=rand();
  const link=oauth().generateAuthUrl({scope:['openid','email','profile'],access_type:'online',state,nonce,code_challenge:sha(verifier).toString('base64url'),code_challenge_method:'S256',...(p==='/oauth/admin'||url.searchParams.get('choose')==='1'?{prompt:'select_account'}:{})});
  res.writeHead(303,{...headers,'Cache-Control':'no-store',Location:link,'Set-Cookie':cookie(stateCookie,stateToken({state,verifier,nonce,adminPath:p==='/oauth/admin',expires:Date.now()+600000}),600)});res.end();return true;
 }
 if(p==='/oauth/google/callback'&&m==='GET'){
  if(!enabled)return send(503,renderPortal({enabled:false}));
  const s=readState(cookies(req)[stateCookie]);const code=url.searchParams.get('code');if(!s||url.searchParams.get('state')!==s.state||!code||code.length>4096)return send(400,renderPortal({enabled:true,notice:'درخواست ورود معتبر نیست؛ دوباره تلاش کنید.'}),{'Set-Cookie':cookie(stateCookie,'',0)});
  try{const google=oauth();const {tokens}=await google.getToken({code,codeVerifier:s.verifier,redirect_uri:origin+'/oauth/google/callback'});const ticket=await google.verifyIdToken({idToken:tokens.id_token,audience:process.env.GOOGLE_CLIENT_ID});const identity=ticket.getPayload();if(!identity||identity.nonce!==s.nonce||(s.adminPath&&safeEmail(identity.email)!==adminEmail))throw new Error('invalid identity');const a=await acceptIdentity(pool,identity);if(a.blocked)return send(429,renderPortal({enabled:true,notice:'درخواست در حال حاضر قابل پذیرش نیست.'}),{'Set-Cookie':cookie(stateCookie,'',0)});go('/portal',{'Set-Cookie':[cookie(stateCookie,'',0),cookie(cookieName,a.token,a.hours*3600)]});return true;}catch{console.warn('LAW_AUTH_CALLBACK_FAILED');return send(401,renderPortal({enabled:true,notice:'تأیید هویت انجام نشد. دوباره تلاش کنید.'}),{'Set-Cookie':cookie(stateCookie,'',0)});}
 }
 const user=enabled?await currentUser(pool,req):null;
 if(p==='/portal'&&m==='GET'){
  let pending=[],cases=[],page=0; if(user?.role==='admin'){page=Math.min(10,Math.max(0,Number.parseInt(url.searchParams.get('page')||'0',10)||0));const q=await pool.query("SELECT id,email,status,created_at,profile_name,profile_picture FROM users WHERE role='client' AND status IN ('pending','approved') ORDER BY created_at,id LIMIT 51 OFFSET $1",[page*50]);pending=q.rows;}
  else if(user?.status==='active'){const q=await pool.query("SELECT id,state,created_at FROM legal_cases WHERE client_id=$1 ORDER BY created_at DESC LIMIT 100",[user.id]);cases=q.rows;}
  return send(200,renderPortal({enabled,user,pending:pending.slice(0,50),cases,page,more:pending.length>50,mailReady:mailConfigured(),filesReady:!!options.filesEnabled}));
 }
 if(p==='/account/accept'&&m==='GET')return send(200,renderAcceptance(user?.role==='client'&&user.status==='approved',!!user));
 if(m!=='POST')return send(405,renderPortal({enabled,notice:'روش درخواست مجاز نیست.'}));
 if(!enabled||!user||!okOrigin(req))return send(403,renderPortal({enabled,notice:'درخواست مجاز نیست.'}));
 if(p==='/auth/logout'){const raw=cookies(req)[cookieName];await pool.query('UPDATE user_sessions SET revoked_at=now() WHERE token_hash=$1',[sha(raw)]);go('/portal',{'Set-Cookie':cookie(cookieName,'',0)});return true;}
 const form=await bodyParams(req);
 if(p==='/account/request'&&user.role==='client'&&['unrequested','pending','rejected'].includes(user.status)){const c=await pool.connect();try{await c.query('BEGIN');await c.query('SELECT pg_advisory_xact_lock(774812038)');const gate=await c.query('SELECT status,rejection_until FROM users WHERE id=$1 FOR UPDATE',[user.id]);if(!gate.rows[0]||gate.rows[0].status!=='unrequested'&&gate.rows[0].status!=='rejected'&&gate.rows[0].status!=='pending'||new Date(gate.rows[0].rejection_until||0)>new Date()){await c.query('COMMIT');return send(403,renderPortal({enabled,notice:'درخواست در حال حاضر مجاز نیست.'}));}const limit=await registerAttempt(c,user.email);if(limit.allowed&&['unrequested','rejected'].includes(gate.rows[0].status)){const count=await c.query("SELECT count(*)::int AS n FROM users WHERE role='client' AND status IN ('pending','approved')");if(count.rows[0].n<500){await c.query("UPDATE users SET status='pending',approved_at=NULL,approved_by=NULL,accepted_at=NULL,quota_bytes=0,created_at=now() WHERE id=$1 AND status IN ('unrequested','rejected')",[user.id]);user.status='pending';}else limit.allowed=false;}if(limit.changed)await audit(c,'registration_requested',limit.allowed?'pending':'denied',user.id,user.id);await c.query('COMMIT');return send(limit.allowed?200:429,renderPortal({enabled,user,notice:limit.allowed?'درخواست شما در صف بررسی مدیر است.':limit.permanent?'درخواست ثبت نام مسدود شده است.':'محدودیت موقت یا ظرفیت صف درخواست فعال است.'}));}catch(e){await c.query('ROLLBACK');throw e;}finally{c.release();}}
 if(p==='/admin/approve'||p==='/admin/reject'){
  if(user.role!=='admin'||user.status!=='active'||user.email!==adminEmail)return send(403,renderPortal({enabled,notice:'فقط مدیر مجاز است.'}));
  const id=form.get('id');if(!id||!/^[-a-f0-9]{36}$/.test(id))return send(400,renderPortal({enabled,notice:'درخواست نامعتبر.'}));
  if(p==='/admin/approve'&&!mailConfigured())return send(503,renderPortal({enabled,user,notice:'ارسال ایمیل پروژه هنوز تنظیم نشده است.'}));
  const c=await pool.connect();let target,token;
  try{await c.query('BEGIN');const q=await c.query("SELECT id,email,status,rejection_count FROM users WHERE id=$1 AND role='client' AND status IN ('pending','approved') FOR UPDATE",[id]);target=q.rows[0];if(!target)throw new Error('state');
  const lim=await c.query('SELECT permanently_blocked FROM registration_limits WHERE email=$1',[target.email]);if(lim.rows[0]?.permanently_blocked)throw new Error('blocked');
  if(p==='/admin/approve'){const recent=await c.query("SELECT 1 FROM account_acceptance WHERE user_id=$1 AND created_at>now()-interval '1 minute' LIMIT 1",[id]);if(recent.rowCount)throw new Error('cooldown');} await c.query('UPDATE account_acceptance SET revoked_at=now() WHERE user_id=$1 AND consumed_at IS NULL AND revoked_at IS NULL',[id]);
  if(p==='/admin/reject'){const n=Math.min(5,target.rejection_count+1),tier=rejectionPolicy(n);await c.query("UPDATE users SET status=$2,quota_bytes=0,rejection_count=$3,rejection_until=CASE WHEN $4=0 THEN NULL ELSE now()+$4*interval '1 day' END WHERE id=$1",[id,tier.permanent?'suspended':'rejected',n,tier.days]);await c.query("UPDATE user_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL",[id]);await audit(c,'registration_rejected','success',user.id,id);}
  else{token=rand();await c.query("UPDATE users SET status='approved',approved_at=now(),approved_by=$2,quota_bytes=0 WHERE id=$1",[id,user.id]);await c.query("INSERT INTO account_acceptance(user_id,token_hash,expires_at) VALUES($1,$2,now()+interval '24 hours')",[id,sha(token)]);await audit(c,'registration_approved','success',user.id,id);}
  await c.query('COMMIT');
  }catch{await c.query('ROLLBACK').catch(()=>{});return send(400,renderPortal({enabled,user,notice:'درخواست قابل تغییر نیست؛ برای ارسال دوبارهٔ ایمیل دست‌کم یک دقیقه صبر کنید.'}));}finally{c.release();}
  if(token){try{await sendAcceptance(target.email,origin+'/account/accept#'+token);await audit(pool,'acceptance_email_sent','success',user.id,target.id);}catch{await audit(pool,'acceptance_email_sent','error',user.id,target.id);return send(502,renderPortal({enabled,user,notice:'تأیید ثبت شد اما ایمیل ارسال نشد؛ از پنل دوباره ارسال کنید.'}));}}
  go('/portal');return true;
 }
 if(p==='/account/accept'&&user.role==='client'){
  const token=form.get('token');if(!token||!/^[A-Za-z0-9_-]{43}$/.test(token))return send(400,renderPortal({enabled,user,notice:'پیوند نامعتبر.'}));
  const c=await pool.connect();try{await c.query('BEGIN');await c.query('SELECT pg_advisory_xact_lock(774812040)');const owner=await c.query("SELECT id FROM users WHERE id=$1 AND status='approved' FOR UPDATE",[user.id]);if(owner.rowCount!==1)throw new Error('invalid');const capacity=await c.query("SELECT count(*)::int AS n FROM users WHERE role='client' AND status='active'");if(capacity.rows[0].n>=500)throw new Error('capacity');const t=await c.query("SELECT id FROM account_acceptance WHERE user_id=$1 AND token_hash=$2 AND revoked_at IS NULL AND consumed_at IS NULL AND expires_at>now() FOR UPDATE",[user.id,sha(token)]);if(t.rowCount!==1)throw new Error('invalid');
  const lim=await c.query('SELECT permanently_blocked FROM registration_limits WHERE email=$1',[user.email]);if(lim.rows[0]?.permanently_blocked)throw new Error('blocked');
  const u=await c.query("UPDATE users SET status='active',quota_bytes=2000000000,accepted_at=now() WHERE id=$1 AND status='approved' AND email_verified_at IS NOT NULL AND approved_by IS NOT NULL RETURNING id",[user.id]);if(u.rowCount!==1)throw new Error('invalid');
  await c.query('UPDATE account_acceptance SET consumed_at=now() WHERE id=$1',[t.rows[0].id]);await audit(c,'registration_accepted','success',user.id,user.id);await c.query('COMMIT');go('/portal');return true;
  }catch{await c.query('ROLLBACK').catch(()=>{});return send(400,renderPortal({enabled,user,notice:'پیوند نامعتبر، مصرف‌شده یا منقضی است.'}));}finally{c.release();}
 }
 return send(403,renderPortal({enabled,notice:'درخواست مجاز نیست.'}));
}
module.exports={handle,policy,rejectionPolicy,profile,acceptIdentity,safeEmail,verifiedGmail,registerAttempt,getAuthenticatedUser:(pool,req)=>enabled?currentUser(pool,req):null,authEnabled:enabled,publicOrigin:origin};

