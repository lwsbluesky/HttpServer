"use strict";
const app=document.querySelector("#shareApp"),token=location.pathname.split("/").filter(Boolean).pop();
const apiBase="/api/public/shares/"+encodeURIComponent(token);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fmt=n=>n<1024?n+" B":n<1048576?(n/1024).toFixed(1)+" KB":n<1073741824?(n/1048576).toFixed(1)+" MB":(n/1073741824).toFixed(1)+" GB";
let currentPath="",currentPage=1;
async function request(url,options={}){
  const response=await fetch(url,{credentials:"same-origin",cache:"no-store",...options});
  const data=await response.json().catch(()=>({detail:"服务器返回了无法识别的内容"}));
  if(!response.ok)throw Object.assign(new Error(data.detail||"分享链接不可用"),{status:response.status});
  return data;
}
function passwordForm(message=""){
  app.innerHTML="<h1>需要访问密码</h1><p class=\"muted\">请输入创建者提供的密码。</p><form id=\"unlockForm\"><label for=\"sharePassword\">分享密码</label><input id=\"sharePassword\" class=\"input\" name=\"password\" type=\"password\" autocomplete=\"current-password\" required maxlength=\"128\"><button class=\"btn\" type=\"submit\">打开文件</button><p class=\"error\" id=\"shareError\" role=\"alert\">"+esc(message)+"</p></form>";
}
function renderCrumbs(path){
  const parts=path?path.split("/"):[],buttons=["<button data-path=\"\">分享内容</button>"];
  parts.forEach((part,i)=>buttons.push("<span>›</span><button data-path=\""+esc(parts.slice(0,i+1).join("/"))+"\">"+esc(part)+"</button>"));
  return "<div class=\"crumbs\">"+buttons.join("")+"</div>";
}
function render(data){
  currentPath=data.path||"";currentPage=data.page||1;
  const status="<p class=\"muted\">有效期至 "+new Date(data.expires_at*1000).toLocaleString()+" · 已使用 "+data.access_count+" / "+(data.max_accesses??"不限")+" 次</p>";
  let tools="<div class=\"toolbar\">";
  if(data.type==="folder"&&data.allow_download)tools+="<a class=\"btn\" href=\""+apiBase+"/download?path="+encodeURIComponent(currentPath)+"\">下载整个文件夹（ZIP）</a>";
  if(data.type==="file"&&data.can_view)tools+="<button class=\"btn secondary\" data-view=\""+esc(currentPath)+"\">预览</button>";
  if(data.type==="file"&&data.allow_download)tools+="<a class=\"btn\" href=\""+apiBase+"/download?path="+encodeURIComponent(currentPath)+"\">下载文件</a>";
  tools+="</div>";
  if(data.type==="file"){
    app.innerHTML="<h1>"+esc(data.name)+"</h1>"+status+"<p>文件大小："+fmt(data.size)+"</p>"+tools;
    return;
  }
  const rows=(data.entries||[]).map(item=>{
    const name=item.type==="folder"?"📁 "+esc(item.name):esc(item.name);
    let actions="";
    if(item.type==="folder")actions="<button class=\"btn secondary\" data-open=\""+esc(item.path)+"\">打开</button>";
    else{
      if(item.can_view)actions+="<button class=\"btn secondary\" data-view=\""+esc(item.path)+"\">预览</button> ";
      if(data.allow_download)actions+="<a class=\"btn\" href=\""+apiBase+"/download?path="+encodeURIComponent(item.path)+"\">下载</a>";
    }
    return "<tr><td class=\"name\">"+name+"</td><td>"+(item.type==="folder"?"文件夹":fmt(item.size))+"</td><td>"+new Date(item.modified*1000).toLocaleString()+"</td><td>"+actions+"</td></tr>";
  }).join("");
  const empty=rows||"<tr><td colspan=\"4\" class=\"muted\">此文件夹为空。</td></tr>";
  let pages="";
  if(data.page>1)pages+="<button class=\"btn secondary\" data-page=\""+(data.page-1)+"\">上一页</button> ";
  if(data.page<data.pages)pages+="<button class=\"btn secondary\" data-page=\""+(data.page+1)+"\">下一页</button>";
  app.innerHTML="<h1>"+esc(data.name)+"</h1>"+status+renderCrumbs(currentPath)+tools+"<p class=\"muted\">共 "+data.total+" 项</p><div class=\"scroll\"><table class=\"table\"><thead><tr><th>名称</th><th>大小</th><th>修改时间</th><th>操作</th></tr></thead><tbody>"+empty+"</tbody></table></div><div class=\"paging\"><span>第 "+data.page+" / "+data.pages+" 页</span><span>"+pages+"</span></div>";
}
async function load(path="",page=1){
  currentPath=path;currentPage=page;app.innerHTML="<p>正在加载分享内容…</p>";
  try{render(await request(apiBase+"?path="+encodeURIComponent(path)+"&page="+page))}
  catch(error){if(error.status===401)passwordForm();else app.innerHTML="<h1>分享链接不可用</h1><p class=\"error\" role=\"alert\">"+esc(error.message)+"</p>"}
}
async function preview(path){
  const url=apiBase+"/view?path="+encodeURIComponent(path);
  if(path.toLowerCase().endsWith(".pdf")){window.open(url,"_blank","noopener,noreferrer");return}
  try{const data=await request(url);document.querySelector("#previewTitle").textContent=data.name;document.querySelector("#previewBody").innerHTML=(data.truncated?"<p class=\"muted\">内容较大，仅显示前 2 MB。</p>":"")+"<pre>"+esc(data.content)+"</pre>";document.querySelector("#previewModal").hidden=false}
  catch(error){alert(error.message)}
}
document.addEventListener("submit",async event=>{
  if(event.target.id!=="unlockForm")return;
  event.preventDefault();const button=event.target.querySelector("button");button.disabled=true;
  try{await request(apiBase+"/unlock",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({password:new FormData(event.target).get("password")})});await load()}
  catch(error){document.querySelector("#shareError").textContent=error.message;button.disabled=false}
});
document.addEventListener("click",event=>{
  const crumb=event.target.closest("[data-path]"),open=event.target.closest("[data-open]"),view=event.target.closest("[data-view]"),page=event.target.closest("[data-page]");
  if(crumb)load(crumb.dataset.path);else if(open)load(open.dataset.open);else if(view)preview(view.dataset.view);else if(page)load(currentPath,+page.dataset.page);
});
document.querySelector("#closePreview").addEventListener("click",()=>{document.querySelector("#previewModal").hidden=true});
document.querySelector("#previewModal").addEventListener("click",event=>{if(event.target.id==="previewModal")event.currentTarget.hidden=true});
load();
