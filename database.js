'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { Pool } = require('pg');
async function initializeDatabase(){
 if(!process.env.DATABASE_URL) throw new Error('DATABASE_URL missing');
 const pool=new Pool({connectionString:process.env.DATABASE_URL,max:3,connectionTimeoutMillis:10000});
 const client=await pool.connect();
 try {
  await client.query('BEGIN');
  await client.query('SELECT pg_advisory_xact_lock(774812037)');
  await client.query('CREATE TABLE IF NOT EXISTS schema_migrations (version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())');
  for(const [version,name] of [[1,'001_initial.sql'],[2,'002_approval_login.sql'],[3,'003_case_storage.sql'],[4,'004_profile_rejection.sql']]){
   const current=await client.query('SELECT 1 FROM schema_migrations WHERE version=$1',[version]);
   if(current.rowCount===0){
    const sql=fs.readFileSync(path.join(__dirname,'migrations',name),'utf8');
    await client.query(sql);
    await client.query('INSERT INTO schema_migrations(version) VALUES($1)',[version]);
   }
  }
  await client.query('COMMIT');
  const required=['users','invitation_tokens','email_verification','user_sessions','legal_cases','case_files','audit_events','registration_limits','account_acceptance','auth_rate_windows','case_file_chunks'];
  const check=await client.query('SELECT count(*)::int AS count FROM information_schema.tables WHERE table_schema=current_schema() AND table_name=ANY($1::text[])',[required]);
  if(check.rows[0].count!==required.length)throw new Error('Incomplete schema');
  console.log('LAW_DB_SCHEMA_READY migration=4 tables=11');
  return pool;
 } catch(e) { await client.query('ROLLBACK').catch(()=>{}); throw e; }
 finally { client.release(); }
}
module.exports={initializeDatabase};

