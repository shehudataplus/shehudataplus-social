const json = (data, status=200) => new Response(JSON.stringify(data), {status, headers:{'content-type':'application/json; charset=utf-8','cache-control':'no-store'}});
const uid = () => crypto.randomUUID();
const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');
async function sha(s){ return hex(await crypto.subtle.digest('SHA-256', enc.encode(s))); }
async function passwordHash(password, salt){
 const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
 const bits = await crypto.subtle.deriveBits({name:'PBKDF2', salt:enc.encode(salt), iterations:150000, hash:'SHA-256'}, key, 256);
 return `${salt}:${hex(bits)}`;
}
async function verify(password, stored){ const [salt] = stored.split(':'); return (await passwordHash(password,salt))===stored; }
function cookie(token, maxAge=60*60*24*14){ return `sid=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`; }
async function auth(req, env){
 const token=(req.headers.get('Cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith('sid='))?.slice(4);
 if(!token) return null;
 const row=await env.DB.prepare('SELECT users.id, users.name, users.email, users.bio, users.avatar_key FROM sessions JOIN users ON users.id=sessions.user_id WHERE sessions.token_hash=? AND sessions.expires_at>?').bind(await sha(token),Date.now()).first();
 return row||null;
}
async function requireUser(req,env){ const user=await auth(req,env); return user; }
async function mediaUrl(key){ return key ? `/api/media/${encodeURIComponent(key)}` : null; }
export async function onRequest({request,env}){
 const url=new URL(request.url), path=url.pathname.replace(/^\/api\/?/,'').split('/').filter(Boolean), method=request.method;
 try {
  if(path[0]==='media' && method==='GET'){
   const key=decodeURIComponent(path.slice(1).join('/')); if(!key || key.includes('..')) return new Response('Not found',{status:404});
   const obj=await env.MEDIA.get(key); if(!obj) return new Response('Not found',{status:404});
   return new Response(obj.body,{headers:{'content-type':obj.httpMetadata?.contentType||'application/octet-stream','cache-control':'public, max-age=86400'}});
  }
  if(path[0]==='auth' && path[1]==='signup' && method==='POST'){
   const b=await request.json(); if(!b.name||!b.email||!b.password||b.password.length<8) return json({error:'Enter your name, email and a password of at least 8 characters.'},400);
   const id=uid(), salt=uid().replaceAll('-','');
   try{ await env.DB.prepare('INSERT INTO users(id,name,email,password_hash) VALUES(?,?,?,?)').bind(id,b.name.trim().slice(0,70),b.email.trim().toLowerCase(),await passwordHash(b.password,salt)).run(); }
   catch(e){ return json({error:'That email address may already be registered.'},409); }
   return await createSession(id,env);
  }
  if(path[0]==='auth' && path[1]==='login' && method==='POST'){
   const b=await request.json(), u=await env.DB.prepare('SELECT id,password_hash FROM users WHERE email=?').bind((b.email||'').trim().toLowerCase()).first();
   if(!u || !(await verify(b.password||'',u.password_hash))) return json({error:'Email or password is incorrect.'},401);
   return await createSession(u.id,env);
  }
  if(path[0]==='auth' && path[1]==='logout' && method==='POST'){
   const token=(request.headers.get('Cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith('sid='))?.slice(4); if(token) await env.DB.prepare('DELETE FROM sessions WHERE token_hash=?').bind(await sha(token)).run();
   return new Response(JSON.stringify({ok:true}),{headers:{'content-type':'application/json','set-cookie:':'', 'Set-Cookie':cookie('',0)}});
  }
  const user=await requireUser(request,env);
  if(path[0]==='me' && method==='GET') return json({user});
  if(path[0]==='users' && method==='GET'){
   const rows=await env.DB.prepare('SELECT id,name,bio,avatar_key FROM users WHERE id<>? ORDER BY created_at DESC LIMIT 40').bind(user?.id||'').all();
   return json({users:rows.results||[]});
  }
  if(path[0]==='feed' && method==='GET'){
   const rows=await env.DB.prepare(`SELECT p.id,p.body,p.media_key,p.created_at,u.id AS user_id,u.name,u.avatar_key,
    (SELECT COUNT(*) FROM likes l WHERE l.post_id=p.id) AS likes,
    (SELECT COUNT(*) FROM comments c WHERE c.post_id=p.id) AS comments,
    EXISTS(SELECT 1 FROM likes l WHERE l.post_id=p.id AND l.user_id=?) AS liked
    FROM posts p JOIN users u ON u.id=p.user_id ORDER BY p.created_at DESC LIMIT 50`).bind(user?.id||'').all();
   return json({posts:rows.results||[]});
  }
  if(!user) return json({error:'Please sign in to continue.'},401);
  if(path[0]==='posts' && method==='POST'){
   const b=await request.json(); let media_key=null;
   if(b.image){ const m=/^data:(image\/(png|jpeg|webp|gif));base64,([\s\S]+)$/.exec(b.image); if(!m) return json({error:'Unsupported image format.'},400); const raw=Uint8Array.from(atob(m[3]),c=>c.charCodeAt(0)); if(raw.length>5*1024*1024) return json({error:'Images must be under 5 MB.'},400); media_key=`posts/${user.id}/${uid()}`; await env.MEDIA.put(media_key,raw,{httpMetadata:{contentType:m[1]}}); }
   if(!(b.body||'').trim()&&!media_key) return json({error:'Write something or add a photo.'},400);
   const id=uid(); await env.DB.prepare('INSERT INTO posts(id,user_id,body,media_key) VALUES(?,?,?,?)').bind(id,user.id,(b.body||'').trim().slice(0,3000),media_key).run(); return json({ok:true,id});
  }
  if(path[0]==='posts' && path[2]==='like' && method==='POST'){
   const postId=path[1], exists=await env.DB.prepare('SELECT 1 FROM likes WHERE user_id=? AND post_id=?').bind(user.id,postId).first();
   if(exists) await env.DB.prepare('DELETE FROM likes WHERE user_id=? AND post_id=?').bind(user.id,postId).run(); else await env.DB.prepare('INSERT OR IGNORE INTO likes(user_id,post_id) VALUES(?,?)').bind(user.id,postId).run(); return json({liked:!exists});
  }
  if(path[0]==='posts' && path[2]==='comments' && method==='GET'){
   const r=await env.DB.prepare('SELECT c.id,c.body,c.created_at,u.name FROM comments c JOIN users u ON u.id=c.user_id WHERE c.post_id=? ORDER BY c.created_at ASC').bind(path[1]).all(); return json({comments:r.results||[]});
  }
  if(path[0]==='posts' && path[2]==='comments' && method==='POST'){
   const b=await request.json(); if(!(b.body||'').trim()) return json({error:'Write a comment first.'},400); await env.DB.prepare('INSERT INTO comments(id,post_id,user_id,body) VALUES(?,?,?,?)').bind(uid(),path[1],user.id,b.body.trim().slice(0,1000)).run(); return json({ok:true});
  }
  if(path[0]==='users' && path[2]==='follow' && method==='POST'){
   if(path[1]===user.id) return json({error:'You cannot follow yourself.'},400); const exists=await env.DB.prepare('SELECT 1 FROM follows WHERE follower_id=? AND followed_id=?').bind(user.id,path[1]).first();
   if(exists) await env.DB.prepare('DELETE FROM follows WHERE follower_id=? AND followed_id=?').bind(user.id,path[1]).run(); else await env.DB.prepare('INSERT OR IGNORE INTO follows(follower_id,followed_id) VALUES(?,?)').bind(user.id,path[1]).run(); return json({following:!exists});
  }
  if(path[0]==='messages' && method==='GET'){
   const peer=path[1]; if(!peer) return json({error:'Choose a person to message.'},400);
   const r=await env.DB.prepare('SELECT m.id,m.body,m.created_at,m.sender_id,u.name AS sender_name FROM messages m JOIN users u ON u.id=m.sender_id WHERE (m.sender_id=? AND m.recipient_id=?) OR (m.sender_id=? AND m.recipient_id=?) ORDER BY m.created_at ASC LIMIT 100').bind(user.id,peer,peer,user.id).all(); return json({messages:r.results||[]});
  }
  if(path[0]==='messages' && method==='POST'){
   const b=await request.json(); if(!b.to||!(b.body||'').trim()) return json({error:'Choose a recipient and enter a message.'},400); await env.DB.prepare('INSERT INTO messages(id,sender_id,recipient_id,body) VALUES(?,?,?,?)').bind(uid(),user.id,b.to,b.body.trim().slice(0,2000)).run(); return json({ok:true});
  }
  if(path[0]==='profile' && method==='PATCH'){
   const b=await request.json(); await env.DB.prepare('UPDATE users SET bio=? WHERE id=?').bind((b.bio||'').slice(0,240),user.id).run(); return json({ok:true});
  }
  return json({error:'Not found.'},404);
 } catch(e){ return json({error:'Something went wrong. Please try again.'},500); }
}
async function createSession(userId,env){ const token=uid()+uid().replaceAll('-',''); await env.DB.prepare('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)').bind(await sha(token),userId,Date.now()+14*86400000).run(); return new Response(JSON.stringify({ok:true}),{headers:{'content-type':'application/json','Set-Cookie':cookie(token)}}); }
