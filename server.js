'use strict';
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const page = fs.readFileSync(path.join(__dirname, 'index.html'));
const logo = fs.readFileSync(path.join(__dirname,'logo.svg'));
const {initializeDatabase}=require('./database');
const {checkBucket}=require('./storage');
const headers = {'Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline' 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Robots-Tag':'noindex, nofollow','Cache-Control':'no-cache'};
async function main(){ await initializeDatabase(); await checkBucket().catch(()=>console.warn('LAW_BUCKET_READ_CHECK_FAILED')); http.createServer((req,res)=>{const pathname=new URL(req.url,'http://localhost').pathname;const head=req.method==='HEAD';if(req.method!=='GET'&&!head){res.writeHead(405,{...headers,Allow:'GET, HEAD'});return res.end();}if(pathname==='/logo.svg'){res.writeHead(200,{...headers,'Content-Type':'image/svg+xml','Content-Length':logo.length});return res.end(head?undefined:logo);}if(pathname==='/health'){res.writeHead(200,{...headers,'Content-Type':'text/plain; charset=utf-8'});return res.end(head?undefined:'ok');}if(pathname==='/'||pathname==='/index.html'){res.writeHead(200,{...headers,'Content-Type':'text/html; charset=utf-8','Content-Length':page.length});return res.end(head?undefined:page);}res.writeHead(404,{...headers,'Content-Type':'text/plain; charset=utf-8'});res.end(head?undefined:'Not found');}).listen(Number(process.env.PORT)||8080,'0.0.0.0'); }
main().catch(()=>{console.error('LAW_DB_SCHEMA_INIT_FAILED');process.exit(1);});
