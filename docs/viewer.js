"use strict";
const $ = id => document.getElementById(id);
const platform = {"rss":"Public RSS","telegram":"Telegram","onion-rss":"Onion RSS","ransomware-live":"Ransomware.live","socradar":"SOCRadar","demo":"Demo"};
const categories=["Ransomware","Data breach","Financial fraud","Malware","Cyber threat"];
const required=["source","kind","published","seen","categories","regions","sectors","priority","basis","link","demo"];
let entries=[];
function parseCsv(input){
  const text=input.replace(/^\uFEFF/,"");let rows=[],row=[],value="",quoted=false;
  function field(){row.push(value);value="";}
  function line(){field();if(row.some(v=>v!==""))rows.push(row);row=[];}
  for(let i=0;i<text.length;i++){
    const c=text[i];
    if(quoted){if(c==='"'){if(text[i+1]==='"'){value+='"';i++;}else quoted=false;}else value+=c;}
    else if(c==='"'&&value==="")quoted=true;
    else if(c===",")field();
    else if(c==="\n")line();
    else if(c==="\r"){if(text[i+1]==="\n")i++;line();}
    else value+=c;
  }
  if(quoted)throw Error("CSV contains an unfinished quoted field.");
  if(row.length||value)line();
  if(!rows.length)throw Error("CSV file is empty.");
  const header=rows.shift().map(v=>v.trim());
  if(required.some(k=>!header.includes(k)))throw Error("Use the CSV exported by India Cyber Watch.");
  return rows.slice(0,10000).filter(r=>r.length===header.length).map(r=>Object.fromEntries(header.map((k,i)=>[k,r[i]]))).map(r=>Object.fromEntries(required.map(k=>[k,(r[k]||"").slice(0,1000)])));
}
const fmt=value=>{if(!value)return "—";const d=new Date(value);return Number.isNaN(d.getTime())?"—":d.toLocaleString("en-IN",{timeZone:"Asia/Kolkata",dateStyle:"medium",timeStyle:"short"});};
function cell(row,text){const td=document.createElement("td");td.textContent=text;row.append(td);return td;}
function badge(td,text){const el=document.createElement("span");el.className="pill "+(text==="High"?"high":"review");el.textContent=text;td.append(el);}
function note(td,text){const el=document.createElement("span");el.className="note";el.textContent=text;td.append(el);}
function empty(parent,txt){const row=document.createElement("tr");const td=cell(row,txt);td.colSpan=7;td.className="empty";parent.append(row);}
function bars(id,counts,labels={}){const el=$(id);el.replaceChildren();const max=Math.max(1,...Object.values(counts));for(const [key,count] of Object.entries(counts)){const row=document.createElement("div");row.className="barline";const label=document.createElement("span");label.textContent=labels[key]||key;const track=document.createElement("div");track.className="bar-track";const fill=document.createElement("div");fill.className="bar-fill";fill.style.width=(count/max*100)+"%";track.append(fill);const n=document.createElement("span");n.className="num";n.textContent=count;row.append(label,track,n);el.append(row);}}
function reference(td,e){
  if(!e.link){td.textContent="Unavailable";return;}
  let url;try{url=new URL(e.link);}catch{td.textContent="Unavailable";return;}
  if(!["http:","https:"].includes(url.protocol)||url.username||url.password||url.search||url.hash){td.textContent="Unavailable";return;}
  if(e.kind==="onion-rss"){
    if(!/^[a-z2-7]{56}\.onion$/.test(url.hostname)){td.textContent="Unavailable";return;}
    const button=document.createElement("button");button.className="secondary";button.textContent="Copy reference";button.addEventListener("click",async()=>{try{await navigator.clipboard.writeText(url.href);button.textContent="Copied";}catch{window.prompt("Copy authorized report reference:",url.href);}});td.append(button);return;
  }
  if(url.protocol!=="https:"||e.kind==="telegram"&&(url.hostname!=="t.me"||!/^\/[A-Za-z][A-Za-z0-9_]{4,31}\/\d+$/.test(url.pathname))){td.textContent="Unavailable";return;}
  if(e.kind==="ransomware-live" && !["ransomware.live","www.ransomware.live"].includes(url.hostname)){td.textContent="Unavailable";return;}
  if(e.kind==="socradar" && !["ransomware.socradar.io","platform.socradar.com"].includes(url.hostname)){td.textContent="Unavailable";return;}
  if(!["telegram","rss","ransomware-live","socradar"].includes(e.kind)){td.textContent="Unavailable";return;}
  const a=document.createElement("a");a.href=url.href;a.target="_blank";a.rel="noopener noreferrer";a.textContent=["ransomware-live","socradar"].includes(e.kind)?"Provider overview":"Open report";td.append(a);
}
function render(){
  const q=$("q").value.trim().toLowerCase(),category=$("category").value,kind=$("kind").value,days=Number($("days").value);
  const matches=entries.filter(e=>(!q||[e.source,e.categories,e.regions,e.sectors].join(" ").toLowerCase().includes(q))&&(!category||e.categories.split(", ").includes(category))&&(!kind||e.kind===kind)&&(!days||new Date(e.seen).getTime()>=Date.now()-days*86400000));
  $("total").textContent=matches.length;$("high").textContent=matches.filter(e=>e.priority==="High").length;$("sources").textContent=new Set(matches.map(e=>e.source)).size;$("loaded").textContent=entries.length;
  bars("categories",Object.fromEntries(categories.map(c=>[c,matches.filter(e=>e.categories.split(", ").includes(c)).length])));bars("platforms",Object.fromEntries(Object.keys(platform).map(k=>[k,matches.filter(e=>e.kind===k).length])),platform);
  $("results").textContent="Showing "+Math.min(matches.length,1000)+" of "+matches.length+" matching reports";
  $("events").replaceChildren();if(!matches.length)empty($("events"),"No matching reports. Import a CSV or load labeled demo data.");
  for(const e of matches.slice(0,1000)){const row=document.createElement("tr");const date=cell(row,fmt(e.seen));if(e.published)note(date,"Published "+fmt(e.published));cell(row,e.categories);cell(row,e.regions);cell(row,e.sectors);const src=cell(row,e.source);note(src,platform[e.kind]||e.kind);const pr=cell(row,"");badge(pr,e.priority);note(pr,e.basis+(e.demo==="1"?" · SYNTHETIC":""));reference(cell(row,""),e);$("events").append(row);}
}
$("file").addEventListener("change",async()=>{
  const file=$("file").files[0];if(!file)return;
  try{if(file.size>10_000_000)throw Error("Choose a CSV under 10 MB.");const next=parseCsv(await file.text());entries=next;$("last").textContent="Imported "+fmt(new Date().toISOString());$("file-name").textContent=file.name+" · "+entries.length+" reports";$("import-error").textContent="";render();}
  catch(e){$("import-error").textContent=e.message;}
  $("file").value="";
});
$("demo").addEventListener("click",()=>{
  const now=new Date().toISOString();entries=[["Ransomware","Assam","Government","High"],["Financial fraud","India","Finance","Review"],["Data breach","Delhi NCR","Education","High"],["Malware","Maharashtra","Healthcare","Review"],["Cyber threat","India","Critical infrastructure","Review"]].map(([categories,regions,sectors,priority])=>({source:"Synthetic example",kind:"demo",published:now,seen:now,categories,regions,sectors,priority,basis:"Demonstration only",link:"",demo:"1"}));$("last").textContent="Synthetic demo — not real threat reports";$("file-name").textContent="";$("import-error").textContent="";render();
});
$("clear").addEventListener("click",()=>{entries=[];$("last").textContent="No report loaded";$("file-name").textContent="";$("import-error").textContent="";render();});
for(const id of ["q","category","kind","days"])$(id).addEventListener(id==="q"?"input":"change",render);
render();
