import http from 'node:http';
import {readFileSync} from 'node:fs';
import {join, extname} from 'node:path';
import pg from 'pg';
import {randomBytes, scryptSync, timingSafeEqual, createHash} from 'node:crypto';

const PORT=Number(process.env.PORT || 3000);
if(!process.env.DATABASE_URL) throw new Error('DATABASE_URL no configurada');
const pool=new pg.Pool({connectionString:process.env.DATABASE_URL,max:5,connectionTimeoutMillis:10000});
const q=(sql,args=[],client=pool)=>client.query(sql,args);
const one=async(sql,args=[],client=pool)=>(await q(sql,args,client)).rows[0];
await q('SELECT id FROM si_beta.users LIMIT 0');
const sql={
 user:email=>one('SELECT id,email,display_name,passhash FROM si_beta.users WHERE email=$1',[email]),
 byid:id=>one('SELECT id,email,display_name FROM si_beta.users WHERE id=$1',[id]),
 accounts:async id=>(await q('SELECT id,kind,balance FROM si_beta.accounts WHERE user_id=$1 ORDER BY kind DESC',[id])).rows.map(a=>({...a,balance:Number(a.balance)}))
};
const hashPwd=(p)=>{const salt=randomBytes(16).toString('hex');return salt+':'+scryptSync(p,salt,64).toString('hex');};
const checkPwd=(p,h)=>{const [salt,hex]=h.split(':');if(!salt||!hex)return false;const a=Buffer.from(hex,'hex'),b=scryptSync(p,salt,64);return a.length===b.length&&timingSafeEqual(a,b);};
const hashToken=(t)=>createHash('sha256').update(t).digest('hex');
const json=(res,status,obj)=>{res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});res.end(JSON.stringify(obj));};
const fail=(res,status,msg)=>json(res,status,{error:msg});
const limits=new Map();
function limited(ip){const now=Date.now();const rec=limits.get(ip)||{n:0,t:now};if(now-rec.t>60000){rec.t=now;rec.n=0;}rec.n++;limits.set(ip,rec);return rec.n>20;}
const auth=async(req)=>{const match=/^Bearer ([a-f0-9]{64})$/.exec(req.headers.authorization||'');if(!match)return null;const session=await one('SELECT user_id FROM si_beta.sessions WHERE tokenhash=$1 AND expires_at>$2',[hashToken(match[1]),Date.now()]);return session?sql.byid(session.user_id):null;};
const createSession=async(userId)=>{const token=randomBytes(32).toString('hex');await q('INSERT INTO si_beta.sessions(tokenhash,user_id,expires_at) VALUES($1,$2,$3)',[hashToken(token),userId,Date.now()+7*86400000]);return token;};
async function tx(fn){const c=await pool.connect();try{await c.query('BEGIN');const v=await fn(c);await c.query('COMMIT');return v;}catch(e){await c.query('ROLLBACK');throw e;}finally{c.release();}}
async function entry(c,account,amount,kind,detail,ref){await q('INSERT INTO si_beta.entries(account_id,amount,kind,detail,reference) VALUES($1,$2,$3,$4,$5)',[account,amount,kind,detail,ref],c);}
const types=['personal','comercial'];
const getBody=async req=>{let data='';for await(const chunk of req){data+=chunk.toString();if(data.length>10000)throw Error('Solicitud demasiado grande');}try{return JSON.parse(data||'{}');}catch{throw Error('JSON inválido');}};
const serve=(url,res)=>{const files={'/':'index.html','/index.html':'index.html','/app.js':'app.js','/styles.css':'styles.css'};const filename=files[url];if(!filename)return fail(res,404,'No encontrado');const type={'.html':'text/html; charset=utf-8','.js':'text/javascript; charset=utf-8','.css':'text/css; charset=utf-8'}[extname(filename)];res.writeHead(200,{'Content-Type':type,'Cache-Control':'no-cache','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'self'; style-src 'self'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'"});res.end(readFileSync(join('public',filename)));};
const handler=async(req,res)=>{
 const pathname=new URL(req.url,'http://localhost').pathname;
 if(req.method==='GET'&&!pathname.startsWith('/api/'))return serve(pathname,res);
 if(pathname==='/api/health'&&req.method==='GET'){try{await q('SELECT 1');return json(res,200,{ok:true,mode:'DEMO',storage:'postgresql'});}catch{return fail(res,503,'Base de datos no disponible');}}
 if(!pathname.startsWith('/api/')||!['GET','POST'].includes(req.method))return fail(res,404,'No encontrado');
 try{
  if(['/api/register','/api/login'].includes(pathname)&&req.method==='POST'){
   if(limited(req.socket.remoteAddress||'unknown'))return fail(res,429,'Demasiados intentos. Probá más tarde.');
   const body=await getBody(req);const email=String(body.email||'').trim().toLowerCase();const password=String(body.password||'');
   if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||email.length>150)return fail(res,400,'Correo inválido');
   if(pathname==='/api/register'){
    const name=String(body.name||'').trim();if(name.length<2||name.length>80||password.length<10||password.length>128)return fail(res,400,'Nombre (2–80 caracteres) y contraseña (10–128 caracteres) requeridos');
    if(await sql.user(email))return fail(res,409,'El correo ya está registrado');
    const uid=await tx(async c=>{const u=await one('INSERT INTO si_beta.users(email,display_name,passhash) VALUES($1,$2,$3) ON CONFLICT(email) DO NOTHING RETURNING id',[email,name,hashPwd(password)],c);if(!u)return null;await q("INSERT INTO si_beta.accounts(user_id,kind) VALUES($1,'personal'),($1,'comercial')",[u.id],c);return u.id;});if(!uid)return fail(res,409,'El correo ya está registrado');
    return json(res,201,{token:await createSession(uid)});
   }
   const user=await sql.user(email);if(!user||!checkPwd(password,user.passhash))return fail(res,401,'Correo o contraseña incorrectos');
   return json(res,200,{token:await createSession(user.id)});
  }
  const user=await auth(req);if(!user)return fail(res,401,'Iniciá sesión');
  if(pathname==='/api/me'&&req.method==='GET')return json(res,200,{user,accounts:await sql.accounts(user.id),demo:true});
  if(pathname==='/api/logout'&&req.method==='POST'){
    const t=(req.headers.authorization||'').replace(/^Bearer /,'');await q('DELETE FROM si_beta.sessions WHERE tokenhash=$1',[hashToken(t)]);return json(res,200,{ok:true});
  }
  if(pathname==='/api/entries'&&req.method==='GET'){
   const records=(await q('SELECT e.amount,e.kind,e.detail,e.reference,e.created_at,a.kind AS account FROM si_beta.entries e JOIN si_beta.accounts a ON a.id=e.account_id WHERE a.user_id=$1 ORDER BY e.id DESC LIMIT 100',[user.id])).rows.map(e=>({...e,amount:Number(e.amount)}));
   return json(res,200,{entries:records});
  }
  if(pathname==='/api/demo-credit'&&req.method==='POST'){
   try{await tx(async c=>{const grant=await one('INSERT INTO si_beta.demo_grants(user_id) VALUES($1) ON CONFLICT DO NOTHING RETURNING user_id',[user.id],c);if(!grant)throw Error('Ya recibiste tu única carga de prueba');const account=await one("UPDATE si_beta.accounts SET balance=balance+5000000 WHERE user_id=$1 AND kind='personal' RETURNING id",[user.id],c);await entry(c,account.id,5000000,'carga de prueba','Saldo ficticio de bienvenida','DEMO-'+user.id);});return json(res,200,{ok:true,amount:5000000});}catch(e){if(e.message==='Ya recibiste tu única carga de prueba')return fail(res,409,e.message);throw e;}
  }
  if(pathname==='/api/transfer'&&req.method==='POST'){
   const b=await getBody(req);const from=String(b.from||'');const to=String(b.to||'');const email=String(b.email||'').trim().toLowerCase();const cents=b.cents;
   if(!types.includes(from)||!types.includes(to)||!Number.isSafeInteger(cents)||cents<100||cents>500000000)return fail(res,400,'Datos inválidos. Importe entre $1 y $5.000.000');
   const recipient=await sql.user(email);if(!recipient)return fail(res,404,'Destinatario no registrado');
   if(recipient.id===user.id&&from===to)return fail(res,400,'Elegí otra sección para mover fondos propios');
   try{await tx(async c=>{
    const rows=(await q('SELECT id,user_id,kind,balance FROM si_beta.accounts WHERE (user_id=$1 AND kind=$2) OR (user_id=$3 AND kind=$4) ORDER BY id FOR UPDATE',[user.id,from,recipient.id,to],c)).rows;
    const src=rows.find(a=>a.user_id===user.id&&a.kind===from),dst=rows.find(a=>a.user_id===recipient.id&&a.kind===to);
    if(!src||!dst)throw Error('Cuenta no disponible');if(Number(src.balance)<cents)throw Error('Saldo insuficiente');
    await q('UPDATE si_beta.accounts SET balance=balance-$1 WHERE id=$2',[cents,src.id],c);
    await q('UPDATE si_beta.accounts SET balance=balance+$1 WHERE id=$2',[cents,dst.id],c);
    const ref='SIM-'+randomBytes(7).toString('hex').toUpperCase();
    await entry(c,src.id,-cents,'transferencia enviada',`A ${recipient.display_name} (${email}) · ${to}`,ref);
    await entry(c,dst.id,cents,'transferencia recibida',`De ${user.display_name} (${user.email}) · ${from}`,ref);
   });return json(res,200,{ok:true});}catch(e){if(['Saldo insuficiente','Cuenta no disponible'].includes(e.message))return fail(res,409,e.message);throw e;}
  }
  return fail(res,404,'Operación no disponible');
 }catch(e){if(['JSON inválido','Solicitud demasiado grande'].includes(e.message))return fail(res,400,e.message);console.error('Error de solicitud:',e.code||e.name);return fail(res,500,'Error interno. Intentá nuevamente');}
};
if(process.env.NODE_ENV!=='test')http.createServer(handler).listen(PORT,'0.0.0.0',()=>console.log(`Soluciones Integrales DEMO en puerto ${PORT}`));
export {handler};
