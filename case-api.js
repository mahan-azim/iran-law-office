'use strict';
const crypto=require('node:crypto');
const {S3Client,PutObjectCommand,GetObjectCommand,DeleteObjectCommand,ListObjectsV2Command}=require('@aws-sdk/client-s3');
const {getAuthenticatedUser,publicOrigin,authEnabled}=require('./auth');
const C=require('./case-crypto');
const key=C.keyFromEnv(process.env.LAW_FILE_ENCRYPTION_KEY);
const configured=process.env.LAW_FILES_ENABLED==='true'&&authEnabled&&!!key&&['AWS_ENDPOINT_URL','AWS_S3_BUCKET_NAME','AWS_ACCESS_KEY_ID','AWS_SECRET_ACCESS_KEY','AWS_DEFAULT_REGION'].every(k=>!!process.env[k])&&process.env.AWS_ENDPOINT_URL.startsWith('https://');
let s3;const inflight=new Map();let totalInflight=0;function client(){return s3||=new S3Client({endpoint:process.env.AWS_ENDPOINT_URL,region:process.env.AWS_DEFAULT_REGION,forcePathStyle:false,maxAttempts:1,credentials:{accessKeyId:process.env.AWS_ACCESS_KEY_ID,secretAccessKey:process.env.AWS_SECRET_ACCESS_KEY}});}
const obj=(bucket,key)=>({Bucket:bucket,Key:key});
const id=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
function send(res,headers,status,data){res.writeHead(status,{...headers,'Cache-Control':'private, no-store','Content-Type':'application/json; charset=utf-8'});res.end(JSON.stringify(data));return true;}
function assert(ok,msg='invalid'){if(!ok)throw new Error(msg);}
async function body(req,limit){const len=Number(req.headers['content-length']);assert(Number.isSafeInteger(len)&&len>=0&&len<=limit);let n=0;const chunks=[];for await(const chunk of req){n+=chunk.length;assert(n<=limit);chunks.push(chunk);}assert(n===len);return Buffer.concat(chunks);}
async function json(req){assert(String(req.headers['content-type']||'').startsWith('application/json'));return JSON.parse((await body(req,8192)).toString('utf8'));}
function owner(user,clientId){return user.role==='admin'||user.id===clientId;}
function fileName(f){return C.decrypt(key,f.name_ciphertext,'name:'+f.id).toString('utf8');}
function caseTitle(c){return c.title_ciphertext?C.decrypt(key,c.title_ciphertext,'case:'+c.id).toString('utf8'):'پرونده';}
async function audit(db,type,actor,target){await db.query("INSERT INTO audit_events(actor_id,target_user_id,event_type,outcome) VALUES($1,$2,$3,'success')",[actor,target,type]);}
async function getCase(db,user,caseId,lock=false){assert(id.test(caseId));const q=await db.query("SELECT c.id,c.client_id,c.title_ciphertext,c.state,u.storage_prefix,u.status AS client_status,u.quota_bytes FROM legal_cases c JOIN users u ON u.id=c.client_id WHERE c.id=$1"+(lock?' FOR UPDATE OF u,c':''),[caseId]);const c=q.rows[0];assert(c&&owner(user,c.client_id)&&c.client_status==='active','no access');return c;}
async function getFile(db,user,fileId,lock=false){assert(id.test(fileId));const q=await db.query("SELECT f.*,c.state AS case_state,u.storage_prefix,u.status AS client_status FROM case_files f JOIN legal_cases c ON c.id=f.case_id AND c.client_id=f.client_id JOIN users u ON u.id=f.client_id WHERE f.id=$1"+(lock?' FOR UPDATE OF f':''),[fileId]);const f=q.rows[0];assert(f&&owner(user,f.client_id)&&f.client_status==='active','no access');return f;}
async function transact(pool,fn){const c=await pool.connect();try{await c.query('BEGIN');const value=await fn(c);await c.query('COMMIT');return value;}catch(e){await c.query('ROLLBACK').catch(()=>{});throw e;}finally{c.release();}}
async function handleCaseAPI(pool,req,res,headers,url){
 const p=url.pathname,m=req.method;if(!p.startsWith('/api/cases')&&!p.startsWith('/api/files'))return false;
 const respond=(status,data)=>send(res,headers,status,data);const page=Math.min(1000,Math.max(0,Number.parseInt(url.searchParams.get('page')||'0',10)||0));
 if(!configured)return respond(503,{error:'file_access_disabled'});
 const user=await getAuthenticatedUser(pool,req);
 if(!user||user.status!=='active')return respond(403,{error:'access_denied'});
 if(m==='POST'&&req.headers.origin!==publicOrigin)return respond(403,{error:'access_denied'});
 const count=inflight.get(user.id)||0;if(count>=2||totalInflight>=8)return respond(429,{error:'busy'});inflight.set(user.id,count+1);totalInflight++;
 try {
 if(p==='/api/cases'&&m==='GET'){
  const q=user.role==='admin'?await pool.query("SELECT c.*,u.email FROM legal_cases c JOIN users u ON u.id=c.client_id ORDER BY created_at DESC,c.id DESC LIMIT 101 OFFSET $1",[page*100]):await pool.query("SELECT * FROM legal_cases WHERE client_id=$1 ORDER BY created_at DESC,id DESC LIMIT 101 OFFSET $2",[user.id,page*100]);
  let clients=[];if(user.role==='admin')clients=(await pool.query("SELECT id,email FROM users WHERE role='client' AND status='active' ORDER BY email LIMIT 500")).rows;
  return respond(200,{page,more:q.rows.length>100,cases:q.rows.slice(0,100).map(c=>({id:c.id,title:caseTitle(c),state:c.state,email:c.email||undefined,created_at:c.created_at})),clients});
 }
 if(p==='/api/cases'&&m==='POST'){
  assert(user.role==='admin','no access');const data=await json(req);assert(id.test(data.client_id));const title=C.cleanName(data.title);const cid=crypto.randomUUID();
  await transact(pool,async db=>{const target=await db.query("SELECT id FROM users WHERE id=$1 AND role='client' AND status='active' FOR UPDATE",[data.client_id]);assert(target.rowCount===1,'no access');await db.query("INSERT INTO legal_cases(id,client_id,title_ciphertext) VALUES($1,$2,$3)",[cid,data.client_id,C.encrypt(key,Buffer.from(title),'case:'+cid)]);await audit(db,'case_created',user.id,data.client_id);});
  return respond(201,{case_id:cid});
 }
 const caseMatch=p.match(/^\/api\/cases\/([^/]+)\/files$/);
 if(caseMatch&&m==='GET'){
  const c=await getCase(pool,user,caseMatch[1]);const q=await pool.query("SELECT id,name_ciphertext,size_bytes,state,created_at FROM case_files WHERE case_id=$1 AND client_id=$2 AND state IN ('stored','reserved','canceling') ORDER BY created_at DESC,id DESC LIMIT 101 OFFSET $3",[c.id,c.client_id,page*100]);return respond(200,{page,more:q.rows.length>100,files:q.rows.slice(0,100).map(f=>({id:f.id,name:fileName(f),size:Number(f.size_bytes),state:f.state,created_at:f.created_at}))});
 }
 if(caseMatch&&m==='POST'){
  const data=await json(req);const name=C.cleanName(data.name),size=data.size;assert(C.validSize(size));const fid=crypto.randomUUID();
  await transact(pool,async db=>{
   await db.query('SELECT pg_advisory_xact_lock(774812041)');
   const c=await getCase(db,user,caseMatch[1],true);assert(c.state==='open','case closed');
   const usage=await db.query("SELECT coalesce(sum(size_bytes),0)::text AS used FROM case_files WHERE client_id=$1 AND state IN ('reserved','stored','canceling')",[c.client_id]);
   assert(BigInt(usage.rows[0].used)+BigInt(size)<=BigInt(c.quota_bytes),'quota');
   const aggregate=await db.query("SELECT coalesce(sum(size_bytes+29*((size_bytes+8388607)/8388608)),0)::text AS used FROM case_files WHERE state IN ('reserved','stored','canceling')");
   assert(BigInt(aggregate.rows[0].used)+BigInt(size+29*Math.ceil(size/C.CHUNK))<=1000000000000n,'quota');
   const path=c.storage_prefix+'/'+c.id+'/'+fid;
   await db.query("INSERT INTO case_files(id,case_id,client_id,bucket_name,object_key,name_ciphertext,size_bytes,upload_reservation_expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,now()+interval '24 hours')",[fid,c.id,c.client_id,process.env.AWS_S3_BUCKET_NAME,path,C.encrypt(key,Buffer.from(name),'name:'+fid),size]);
   await audit(db,'upload_reserved',user.id,c.client_id);
  });
  return respond(201,{file_id:fid,chunk_size:C.CHUNK});
 }
 const chunk=p.match(/^\/api\/files\/([^/]+)\/chunks\/(\d{1,3})$/);
 if(chunk&&m==='POST'){
  const ix=Number(chunk[2]),f0=await getFile(pool,user,chunk[1]);const expected=C.expectedChunkSize(Number(f0.size_bytes),ix);
  assert(f0.state==='reserved'&&f0.case_state==='open'&&new Date(f0.upload_reservation_expires_at)>new Date(),'upload closed');
  assert(req.headers['content-type']==='application/octet-stream');const plain=await body(req,expected);assert(plain.length===expected);
  // Serialize one file's chunk writes. A random object suffix prevents overwriting a previous object.
  let uploaded=null;
  try{await transact(pool,async db=>{
   const f=await getFile(db,user,chunk[1],true);assert(f.state==='reserved'&&f.case_state==='open'&&new Date(f.upload_reservation_expires_at)>new Date(),'upload closed');
   const existing=await db.query('SELECT plain_hash FROM case_file_chunks WHERE file_id=$1 AND chunk_index=$2',[f.id,ix]);
   if(existing.rowCount){assert(Buffer.from(existing.rows[0].plain_hash).equals(C.hash(plain)),'chunk conflict');return;}
   const suffix=crypto.randomUUID();const objectKey=f.object_key+'/'+String(ix).padStart(3,'0')+'-'+suffix;
   const data=C.encrypt(key,plain,'chunk:'+f.id+':'+ix+':'+expected);
   await client().send(new PutObjectCommand({...obj(f.bucket_name,objectKey),Body:data,ContentType:'application/octet-stream'}),{abortSignal:AbortSignal.timeout(25000)});uploaded={bucket:f.bucket_name,key:objectKey};
   await db.query('INSERT INTO case_file_chunks(file_id,chunk_index,object_key,plain_size,plain_hash) VALUES($1,$2,$3,$4,$5)',[f.id,ix,objectKey,expected,C.hash(plain)]);
  });}catch(e){if(uploaded)console.warn('LAW_UPLOAD_ORPHAN_REVIEW_NEEDED');throw e;}
  return respond(200,{ok:true,index:ix});
 }
 const finish=p.match(/^\/api\/files\/([^/]+)\/complete$/);
 if(finish&&m==='POST'){
  await transact(pool,async db=>{const f=await getFile(db,user,finish[1],true);if(f.state==='stored')return;assert(f.state==='reserved'&&f.case_state==='open'&&new Date(f.upload_reservation_expires_at)>new Date(),'upload closed');const q=await db.query('SELECT chunk_index,plain_size FROM case_file_chunks WHERE file_id=$1 ORDER BY chunk_index',[f.id]);const total=Number(f.size_bytes);assert(q.rows.length===Math.ceil(total/C.CHUNK)&&q.rows.every((r,i)=>r.chunk_index===i&&r.plain_size===C.expectedChunkSize(total,i)),'incomplete');await db.query("UPDATE case_files SET state='stored',upload_reservation_expires_at=NULL WHERE id=$1",[f.id]);await audit(db,'file_stored',user.id,f.client_id);});return respond(200,{ok:true});
 }
 const cancel=p.match(/^\/api\/files\/([^/]+)\/cancel$/);
 if(cancel&&m==='POST'){
  // Commit an irreversible state transition on the incomplete upload only, before removing any chunks.
  await transact(pool,async db=>{const f=await getFile(db,user,cancel[1],true);assert(['reserved','canceling'].includes(f.state),'only incomplete uploads can be canceled');if(f.state==='reserved'){await db.query("UPDATE case_files SET state='canceling' WHERE id=$1",[f.id]);await audit(db,'incomplete_upload_cancel_started',user.id,f.client_id);}});
  const done=await transact(pool,async db=>{const f=await getFile(db,user,cancel[1],true);assert(f.state==='canceling');const prefix=f.object_key+'/';const objects=await client().send(new ListObjectsV2Command({Bucket:f.bucket_name,Prefix:prefix,MaxKeys:12}),{abortSignal:AbortSignal.timeout(20000)});
   const contents=objects.Contents||[];for(const o of contents){assert(typeof o.Key==='string'&&o.Key.startsWith(prefix)&&o.Key.length>prefix.length,'unexpected object');}
   // Delete exact server-generated keys, never a user-supplied path or another file's prefix.
   await Promise.all(contents.map(o=>client().send(new DeleteObjectCommand(obj(f.bucket_name,o.Key)),{abortSignal:AbortSignal.timeout(20000)})));
   if(contents.length>0)return false;assert(!objects.IsTruncated,'unexpected list');await db.query('DELETE FROM case_file_chunks WHERE file_id=$1',[f.id]);await db.query("UPDATE case_files SET state='failed',upload_reservation_expires_at=NULL WHERE id=$1",[f.id]);await audit(db,'incomplete_upload_canceled',user.id,f.client_id);return true;
  });return respond(200,{ok:true,done});
 }
 const uploadInfo=p.match(/^\/api\/files\/([^/]+)\/upload-status$/);
 if(uploadInfo&&m==='GET'){const f=await getFile(pool,user,uploadInfo[1]);assert(f.state==='reserved'&&new Date(f.upload_reservation_expires_at)>new Date(),'upload closed');const q=await pool.query('SELECT chunk_index,plain_hash FROM case_file_chunks WHERE file_id=$1 ORDER BY chunk_index',[f.id]);return respond(200,{file_id:f.id,size:Number(f.size_bytes),name:fileName(f),chunk_size:C.CHUNK,chunks:q.rows.map(r=>({index:r.chunk_index,hash:Buffer.from(r.plain_hash).toString('hex')}))});}
 const download=p.match(/^\/api\/files\/([^/]+)\/download$/);
 if(download&&m==='GET'){
  const f=await getFile(pool,user,download[1]);assert(f.state==='stored','no access');const q=await pool.query('SELECT chunk_index,object_key,plain_size,plain_hash FROM case_file_chunks WHERE file_id=$1 ORDER BY chunk_index',[f.id]);const total=Number(f.size_bytes);assert(q.rows.length===Math.ceil(total/C.CHUNK)&&q.rows.every((r,i)=>r.chunk_index===i&&r.plain_size===C.expectedChunkSize(total,i)),'incomplete');
  await audit(pool,'file_download',user.id,f.client_id);res.writeHead(200,{...headers,'Cache-Control':'private, no-store','Content-Type':'application/octet-stream','Content-Disposition':C.contentDisposition(fileName(f)),'Content-Length':total});
  for(const row of q.rows){
   const object=await client().send(new GetObjectCommand(obj(f.bucket_name,row.object_key)),{abortSignal:AbortSignal.timeout(25000)});
   assert(Number(object.ContentLength)===row.plain_size+29,'corrupt object');
   const parts=[];let received=0;for await(const part of object.Body){received+=part.length;assert(received<=row.plain_size+29,'corrupt object');parts.push(Buffer.from(part));}const bytes=Buffer.concat(parts);assert(bytes.length===row.plain_size+29,'corrupt object');
   const plain=C.decrypt(key,bytes,'chunk:'+f.id+':'+row.chunk_index+':'+row.plain_size);
   assert(plain.length===row.plain_size&&C.hash(plain).equals(Buffer.from(row.plain_hash)),'corrupt object');
   if(!res.write(plain))await new Promise((resolve,reject)=>{const end=()=>reject(new Error('closed'));res.once('close',end);res.once('drain',()=>{res.off('close',end);resolve();});});
  }
  res.end();return true;
 }
 return respond(404,{error:'not_found'});
 }catch(e){if(res.headersSent){res.destroy();return true;}return respond(e.message==='quota'?409:e.message==='no access'?403:400,{error:e.message==='quota'?'quota_exceeded':e.message==='no access'?'access_denied':'request_failed'});}finally{totalInflight--;const left=(inflight.get(user.id)||1)-1;if(left<=0)inflight.delete(user.id);else inflight.set(user.id,left);}
}
module.exports={handleCaseAPI,filesEnabled:configured};

