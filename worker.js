// Cloudflare Worker: secure GitHub Contents API bridge.
// Configure secrets: ADMIN_PASSWORD, SESSION_SECRET, GITHUB_TOKEN
// Configure vars: GITHUB_OWNER, GITHUB_REPO, GITHUB_BRANCH, ALLOWED_ORIGIN
const enc = new TextEncoder();
const b64u = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
const fromB64u = (s) => Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")),c=>c.charCodeAt(0));
async function sign(payload, secret) {
  const key=await crypto.subtle.importKey("raw",enc.encode(secret),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
  return b64u(await crypto.subtle.sign("HMAC",key,enc.encode(payload)));
}
async function valid(token, env) {
  try {
    const [p,s]=token.split(".");
    if (!p||!s||!env.SESSION_SECRET) return false;
    const expected=await sign(p,env.SESSION_SECRET);
    if (expected!==s) return false;
    const data=JSON.parse(new TextDecoder().decode(fromB64u(p)));
    return data.exp>Date.now();
  } catch { return false; }
}
function cors(env) {
  return {"Access-Control-Allow-Origin":env.ALLOWED_ORIGIN||"https://YOUR-GITHUB-USERNAME.github.io",
    "Access-Control-Allow-Headers":"Content-Type, Authorization",
    "Access-Control-Allow-Methods":"GET, PUT, POST, OPTIONS",
    "Vary":"Origin"};
}
function reply(data,status,env) {
  return new Response(JSON.stringify(data),{status,headers:{...cors(env),"Content-Type":"application/json","Cache-Control":"no-store"}});
}
async function gh(path, env, init={}) {
  const url=`https://api.github.com/repos/${env.GITHUB_OWNER}/${env.GITHUB_REPO}/contents/${path}`;
  return fetch(url,{...init,headers:{
    "Authorization":`Bearer ${env.GITHUB_TOKEN}`,
    "Accept":"application/vnd.github+json",
    "X-GitHub-Api-Version":"2022-11-28",
    "User-Agent":"Sujal-Website-Studio",
    ...(init.headers||{})
  }});
}
function toBase64(bytes) {
  let binary="";
  const chunk=0x8000;
  for(let i=0;i<bytes.length;i+=chunk) binary+=String.fromCharCode(...bytes.subarray(i,i+chunk));
  return btoa(binary);
}
async function writeFile(path, bytes, message, env, contentType="application/octet-stream") {
  let sha;
  const old=await gh(path,env);
  if(old.ok) sha=(await old.json()).sha;
  const body={message,content:toBase64(bytes),branch:env.GITHUB_BRANCH||"main"};
  if(sha) body.sha=sha;
  const r=await gh(path,env,{method:"PUT",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
  if(!r.ok) throw new Error(`GitHub write failed (${r.status}): ${await r.text()}`);
  return await r.json();
}
export default {
 async fetch(request,env) {
  if(request.method==="OPTIONS") return new Response(null,{status:204,headers:cors(env)});
  const u=new URL(request.url);
  if(u.pathname==="/api/login" && request.method==="POST") {
    const body=await request.json().catch(()=>({}));
    if(!env.ADMIN_PASSWORD||!env.SESSION_SECRET) return reply({error:"Worker secrets are not configured."},503,env);
    if(typeof body.password!=="string"||body.password!==env.ADMIN_PASSWORD) {
      await new Promise(r=>setTimeout(r,900));
      return reply({error:"Incorrect password."},401,env);
    }
    const p=b64u(enc.encode(JSON.stringify({exp:Date.now()+6*60*60*1000})));
    return reply({token:p+"."+await sign(p,env.SESSION_SECRET),expiresIn:21600},200,env);
  }
  if(!u.pathname.startsWith("/api/")) return reply({error:"Not found"},404,env);
  const token=(request.headers.get("Authorization")||"").replace(/^Bearer\s+/i,"");
  if(!await valid(token,env)) return reply({error:"Please sign in again."},401,env);
  if(!env.GITHUB_OWNER||!env.GITHUB_REPO||!env.GITHUB_TOKEN) return reply({error:"GitHub Worker configuration is incomplete."},503,env);
  if(u.pathname==="/api/content" && request.method==="GET") {
    const r=await gh("content.json",env);
    if(r.status===404) return reply({},200,env);
    if(!r.ok) return reply({error:"Could not read website content."},502,env);
    const f=await r.json();
    const raw=await fetch(f.download_url);
    return new Response(await raw.text(),{headers:{...cors(env),"Content-Type":"application/json","Cache-Control":"no-store"}});
  }
  if(u.pathname==="/api/content" && request.method==="PUT") {
    const data=await request.json();
    const bytes=enc.encode(JSON.stringify(data,null,2));
    await writeFile("content.json",bytes,"Update website content using Sujal Website Studio",env);
    return reply({ok:true,message:"Content committed to GitHub. GitHub Pages will publish it shortly."},200,env);
  }
  if(u.pathname==="/api/asset" && request.method==="POST") {
    const body=await request.json();
    if(typeof body.data!=="string"||!/^data:image\/(png|jpeg|webp|gif);base64,/.test(body.data)) return reply({error:"Only PNG, JPG, WEBP or GIF images are accepted."},400,env);
    const [head,b64]=body.data.split(",");
    if(b64.length>5_000_000) return reply({error:"Image is too large. Please use an image under about 3.5 MB."},413,env);
    const bytes=Uint8Array.from(atob(b64),c=>c.charCodeAt(0));
    const ext=head.includes("png")?"png":head.includes("webp")?"webp":head.includes("gif")?"gif":"jpg";
    const name=`assets/${crypto.randomUUID()}.${ext}`;
    await writeFile(name,bytes,"Upload image using Sujal Website Studio",env);
    return reply({url:`/${name}`},200,env);
  }
  return reply({error:"Not found"},404,env);
 }
};
