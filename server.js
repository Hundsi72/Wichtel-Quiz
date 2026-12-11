'use strict';
const http=require('node:http'), fs=require('node:fs/promises'), path=require('node:path'), crypto=require('node:crypto');
const player=process.env.QUIZ_PASSWORD, admin=process.env.ADMIN_PASSWORD;
if(!player||!admin||player.length<12||admin.length<16||player===admin) throw Error('Set distinct QUIZ_PASSWORD (12+ chars) and ADMIN_PASSWORD (16+ chars).');
const secret=crypto.randomBytes(32), secure=process.env.RENDER==='true'||process.env.COOKIE_SECURE==='true';
const dir=process.env.QUIZ_DATA_DIR||path.join(__dirname,'private-data'), catalog=path.join(dir,'catalog.json');
const LIMIT=64*1024*1024, lifetime=12*60*60*1000, attempts=new Map();
const hash=s=>crypto.createHash('sha256').update(s).digest();
const equal=(a,b)=>crypto.timingSafeEqual(hash(a),hash(b));
const sign=s=>crypto.createHmac('sha256',secret).update(s).digest('hex');
function session(req){const match=(req.headers.cookie||'').match(/(?:^|;\s*)quiz_session=([^;]+)/);if(!match)return null;const [role,expiry,nonce,sig]=match[1].split('.');if(!['player','admin'].includes(role)||!nonce||!sig||!Number.isFinite(Number(expiry))||Number(expiry)<=Date.now())return null;return equal(sig,sign([role,expiry,nonce].join('.')))?role:null}
function cookie(role){const value=[role,Date.now()+lifetime,crypto.randomBytes(16).toString('hex')].join('.');return 'quiz_session='+value+'.'+sign(value)+'; Path=/; HttpOnly; SameSite=Strict; Max-Age=43200'+(secure?'; Secure':'')}
function send(res,status,body,type='text/plain; charset=utf-8',extra={}){res.writeHead(status,{'Content-Type':type,'Cache-Control':'no-store, private','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'same-origin','Content-Security-Policy':"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data: https:; media-src 'self' data: blob: https:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",...extra});res.end(body)}
function redirect(res,url,extra={}){send(res,303,'Weiterleitung','text/plain; charset=utf-8',{Location:url,...extra})}
function loginPage(res,role,msg='',code=200){const isAdmin=role==='admin';send(res,code,'<!doctype html><html lang="de"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Wichtel-Quiz · Anmeldung</title><style>body{background:radial-gradient(ellipse at top,#243e79,#080e22);color:white;min-height:100vh;margin:0;display:grid;place-items:center;font:17px system-ui}main{width:min(380px,85vw);box-sizing:border-box;padding:28px;background:#111e3c;border:1px solid #e8c67b;border-radius:20px}h1{color:#e8c67b}label,input,button{display:block;width:100%;box-sizing:border-box}input,button{font:inherit;padding:12px;border-radius:8px;margin:12px 0}button{background:#e8c67b;color:#15213a;font-weight:bold;border:0}p{line-height:1.5}</style><main><h1>◆ Wichtel-Quiz</h1><p>'+(isAdmin?'Frageneditor – Admin-Anmeldung':'Spieler-Anmeldung')+'</p><form method="post" action="/login/'+role+'"><label>Passwort<input name="password" type="password" required autofocus autocomplete="current-password"></label><button>Anmelden</button></form><p role="status">'+msg+'</p></main></html>','text/html; charset=utf-8')}
function sameOrigin(req){
 const site=req.headers['sec-fetch-site'];
 if(site&&site!=='same-origin'&&site!=='none')return false;
 const expected=new URL(process.env.PUBLIC_ORIGIN||process.env.RENDER_EXTERNAL_URL||(secure?'https://':'http://')+req.headers.host).origin;
 const origin=req.headers.origin;
 if(origin&&origin!=='null')return origin===expected;
 // A same-origin form may have a null Origin under the previous no-referrer policy.
 // Fetch Metadata is browser-controlled; do not accept null/missing origins from other sites.
 return site==='same-origin';
}
async function body(req,limit){let n=0, chunks=[];for await(const chunk of req){n+=chunk.length;if(n>limit){const e=Error('too large');e.status=413;throw e}chunks.push(chunk)}return Buffer.concat(chunks).toString('utf8')}
function valid(q){if(!q||typeof q.q!=='string'||!q.q.trim()||q.q.length>500||!Array.isArray(q.answers)||q.answers.length!==4||q.answers.some(a=>typeof a!=='string'||!a.trim()||a.length>2000)||!Number.isInteger(q.correct)||q.correct<0||q.correct>3||!['none','image','video','audio'].includes(q.type)||typeof q.src!=='string')return false;const r=q.rect; if(!Array.isArray(r)||r.length!==4||r.some(n=>typeof n!=='number'||!Number.isFinite(n))||r[0]<0||r[1]<0||r[2]<=0||r[3]<=0||r[0]+r[2]>100||r[1]+r[3]>100)return false;if(q.type==='none')return q.src==='';return (q.src.startsWith('data:'+q.type+'/')&&/^data:(image|video|audio)\/[a-z0-9.+-]+;base64,[a-z0-9+/=\r\n]+$/i.test(q.src))||/^https:\/\//i.test(q.src)}
async function servePage(res,file){let html=await fs.readFile(path.join(__dirname,file),'utf8');html=html.replace('<head>','<head><script>window.QUIZ_SERVER=true;</script>');send(res,200,html,'text/html; charset=utf-8')}
const server=http.createServer(async(req,res)=>{try{
 const p=new URL(req.url,'http://localhost').pathname, role=session(req);
 if(req.method==='GET'&&p==='/health')return send(res,200,'ok');
 if(req.method==='GET'&&(p==='/login/player'||p==='/login/admin'))return loginPage(res,p.split('/')[2]);
 if(req.method==='POST'&&(p==='/login/player'||p==='/login/admin')){
  const target=p.split('/')[2];if(!sameOrigin(req))return send(res,403,'Unzulässige Herkunft');
  const ip=(secure?(req.headers['x-forwarded-for']||'').split(',').pop().trim():'')||req.socket.remoteAddress;const now=Date.now();for(const [k,v] of attempts)if(v.until<=now)attempts.delete(k);
  let a=attempts.get(ip)||{count:0,until:now+15*60*1000};if(a.count>=10||attempts.size>=10000)return loginPage(res,target,'Zu viele Anmeldeversuche. Bitte später erneut versuchen.',429);
  const input=new URLSearchParams(await body(req,4096)).get('password')||'';
  if(!equal(input,target==='admin'?admin:player)){a.count++;attempts.set(ip,a);return loginPage(res,target,'Falsches Passwort.',401)}
  attempts.delete(ip);return redirect(res,target==='admin'?'/editor.html':'/',{'Set-Cookie':cookie(target)})
 }
 if(req.method==='POST'&&p==='/logout'){if(!sameOrigin(req))return send(res,403,'Unzulässige Herkunft');return redirect(res,'/login/player',{'Set-Cookie':'quiz_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0'+(secure?'; Secure':'')})}
 if(req.method==='GET'&&(p==='/'||p==='/index.html'))return role?await servePage(res,'index.html'):redirect(res,'/login/player');
 if(req.method==='GET'&&p==='/editor.html')return role==='admin'?await servePage(res,'editor.html'):redirect(res,'/login/admin');
 if(p==='/api/catalog'){
  if(!role)return send(res,401,'Anmeldung erforderlich');
  if(req.method==='GET'){let raw;try{raw=await fs.readFile(catalog,'utf8')}catch(e){if(e.code!=='ENOENT')throw e;raw='null'}return send(res,200,raw,'application/json; charset=utf-8')}
  if(req.method==='PUT'){if(role!=='admin'||!sameOrigin(req))return send(res,403,'Nur Admins dürfen speichern');const raw=await body(req,LIMIT);let data;try{data=JSON.parse(raw)}catch{return send(res,400,'Ungültiges JSON')};if(!Array.isArray(data)||!data.length||data.length>500||!data.every(valid))return send(res,400,'Ungültiger Katalog: Medien als Upload oder HTTPS-Adresse verwenden.');await fs.mkdir(dir,{recursive:true,mode:0o700});const tmp=catalog+'.'+crypto.randomBytes(8).toString('hex');try{await fs.writeFile(tmp,JSON.stringify(data),{mode:0o600});await fs.rename(tmp,catalog)}finally{await fs.rm(tmp,{force:true})}return send(res,200,'ok')}
 }
 return send(res,404,'Nicht gefunden');
}catch(e){console.error('Request error:',e.code||e.status||e.name);if(!res.headersSent&&!res.destroyed)send(res,e.status||500,e.status===413?'Katalog zu groß (maximal 64 MiB).':'Serverfehler');else res.end()}});
server.requestTimeout=120000;server.listen(Number(process.env.PORT)||3000,'0.0.0.0',()=>console.log('Wichtel-Quiz server ready'));
