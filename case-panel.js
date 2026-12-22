'use strict';
const app=document.getElementById('case-app'),message=document.getElementById('case-message'),controls=document.getElementById('case-controls'),list=document.getElementById('case-list');
const admin=app.dataset.role==='admin';
function el(tag,text){const n=document.createElement(tag);if(text)n.textContent=text;return n;}
function status(text){message.textContent=text;}
async function req(path,options={}){const r=await fetch(path,{credentials:'same-origin',...options});if(!r.ok){let info;try{info=await r.json()}catch{}throw new Error(info?.error==='quota_exceeded'?'سهمیهٔ فایل کافی نیست.':r.status===429?'لطفاً پس از پایان درخواست جاری دوباره امتحان کنید.':'درخواست انجام نشد.');}return r.json();}
const json=data=>({method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
function action(label,fn){const b=el('button',label);b.type='button';b.addEventListener('click',async()=>{b.disabled=true;try{await fn();}catch(e){status(e.message||'خطای موقت');}finally{b.disabled=false;}});return b;}
function format(n){return (n/1024/1024).toFixed(2)+' MiB';}
async function loadFiles(c,target,page=0){
 target.replaceChildren();const data=await req('/api/cases/'+encodeURIComponent(c.id)+'/files?page='+page);
 for(const f of data.files){const row=el('div');row.className='row';row.append(el('span',f.name+' — '+format(f.size)));
 if(f.state==='stored'){const a=el('a','دانلود');a.className='btn';a.href='/api/files/'+encodeURIComponent(f.id)+'/download';row.append(a);}
 else{row.append(el('small',f.state==='canceling'?'در حال لغو':'آپلود ناقص'));row.append(action('لغو آپلود ناقص',async()=>{if(!confirm('فقط بخش‌های ناقص همین آپلود حذف شوند؟'))return;let result;do{result=await req('/api/files/'+encodeURIComponent(f.id)+'/cancel',{method:'POST'});status('در حال پاک‌سازی آپلود ناقص…');}while(!result.done);await loadFiles(c,target);}));if(f.state==='reserved'){const resume=el('input');resume.type='file';resume.setAttribute('aria-label','انتخاب دوبارهٔ همان فایل');row.append(resume,action('ادامهٔ آپلود',async()=>{const file=resume.files[0];if(!file)throw new Error('همان فایل قبلی را انتخاب کنید.');const info=await req('/api/files/'+encodeURIComponent(f.id)+'/upload-status');if(file.size!==info.size||file.name!==info.name)throw new Error('نام یا اندازهٔ فایل متفاوت است.');const hashes=new Map(info.chunks.map(c=>[c.index,c.hash]));const n=Math.ceil(file.size/info.chunk_size);for(let i=0;i<n;i++){const part=file.slice(i*info.chunk_size,Math.min(file.size,(i+1)*info.chunk_size));status('در حال بررسی و ارسال '+Math.round(i/n*100)+'٪');if(hashes.has(i)){const digest=await crypto.subtle.digest('SHA-256',await part.arrayBuffer());const hex=Array.from(new Uint8Array(digest),b=>b.toString(16).padStart(2,'0')).join('');if(hex!==hashes.get(i))throw new Error('محتوای فایل با آپلود قبلی متفاوت است.');continue;}await req('/api/files/'+encodeURIComponent(f.id)+'/chunks/'+i,{method:'POST',headers:{'Content-Type':'application/octet-stream'},body:part});}await req('/api/files/'+encodeURIComponent(f.id)+'/complete',{method:'POST'});status('آپلود تکمیل شد.');await loadFiles(c,target);}));}}
 target.append(row);}
 if(page>0)target.append(action('صفحهٔ قبلی فایل‌ها',()=>loadFiles(c,target,page-1)));if(data.more)target.append(action('صفحهٔ بعدی فایل‌ها',()=>loadFiles(c,target,page+1)));
 const chooser=el('input');chooser.type='file';chooser.setAttribute('aria-label','انتخاب سند');target.append(chooser);
 target.append(action('آپلود',async()=>{
  const file=chooser.files[0];if(!file||file.size<1)throw new Error('یک فایل معتبر انتخاب کنید.');
  const init=await req('/api/cases/'+encodeURIComponent(c.id)+'/files',json({name:file.name,size:file.size}));const n=Math.ceil(file.size/init.chunk_size);
  for(let i=0;i<n;i++){const part=file.slice(i*init.chunk_size,Math.min(file.size,(i+1)*init.chunk_size));status('در حال ارسال فایل '+Math.round(i/n*100)+'٪');await req('/api/files/'+encodeURIComponent(init.file_id)+'/chunks/'+i,{method:'POST',headers:{'Content-Type':'application/octet-stream'},body:part});}
  await req('/api/files/'+encodeURIComponent(init.file_id)+'/complete',{method:'POST'});status('سند به‌صورت رمزنگاری‌شده ذخیره شد.');await loadFiles(c,target);
 }));
}
async function refresh(page=0){status('در حال دریافت فهرست…');const data=await req('/api/cases?page='+page);controls.replaceChildren();list.replaceChildren();if(admin){
 const select=el('select');select.setAttribute('aria-label','انتخاب موکل');for(const c of data.clients){const opt=el('option',c.email);opt.value=c.id;select.append(opt)}const title=el('input');title.placeholder='عنوان پرونده';title.setAttribute('aria-label','عنوان پرونده');controls.append(select,title,action('ساخت پرونده',async()=>{if(!select.value||!title.value.trim())throw new Error('موکل و عنوان پرونده را وارد کنید.');await req('/api/cases',json({client_id:select.value,title:title.value}));await refresh();}));}
 for(const c of data.cases){const details=el('details');const summary=el('summary',c.title+(c.email?' – '+c.email:''));const target=el('div');details.append(summary,target);details.addEventListener('toggle',()=>{if(details.open)loadFiles(c,target).catch(e=>status(e.message))});list.append(details);}if(page>0)list.append(action('صفحهٔ قبلی پرونده‌ها',()=>refresh(page-1)));if(data.more)list.append(action('صفحهٔ بعدی پرونده‌ها',()=>refresh(page+1)));status(data.cases.length?'پرونده‌ها آماده‌اند.':'هنوز پرونده‌ای در این صفحه نیست.');}
refresh().catch(e=>status(e.message));

