"use strict";
const $ = id => document.getElementById(id);
// Remember only panel open/closed preferences, never settings, reports or credentials.
function initAccordions(){
  const panels=[...document.querySelectorAll("details[data-remember]")];
  for(const panel of panels){
    const key="icw:viewer:panel:"+panel.id;
    try{panel.open=localStorage.getItem(key)==="1";}catch{}
    panel.addEventListener("toggle",()=>{try{localStorage.setItem(key,panel.open?"1":"0");}catch{}});
  }
  function revealSection(){
    const panel=panels.find(p=>location.hash==="#"+p.id);
    if(panel){panel.open=true;panel.scrollIntoView({block:"start",behavior:matchMedia("(prefers-reduced-motion: reduce)").matches?"auto":"smooth"});}
  }
  for(const link of document.querySelectorAll('a[href^="#"]')){
    link.addEventListener("click",()=>{const panel=panels.find(p=>link.getAttribute("href")==="#"+p.id);if(panel)panel.open=true;});
  }
  window.addEventListener("hashchange",revealSection);
  if(location.hash)revealSection();
}
initAccordions();

const platform = {"rss":"Public RSS","cert-in":"CERT-In","telegram":"Telegram","onion-rss":"Onion RSS","onion-report":"Reviewed onion index","web-report":"Reviewed web index","ransomware-live":"Ransomware.live","socradar":"SOCRadar","demo":"Demo"};
const categories=["Ransomware","Data breach","Financial fraud","Malware","Cyber threat","Exam paper leak"];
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
  return rows.slice(0,10000).filter(r=>r.length===header.length).map(r=>Object.fromEntries(header.map((k,i)=>[k,r[i]]))).map(r=>Object.fromEntries([...required,"incident_id","victim","actor","research_url","research_label","victim_url","group_url","headline","institutions","signals","evidence_type"].map(k=>[k,(r[k]||"").slice(0,1000)])));
}
const fmt=value=>{if(!value)return "—";const d=new Date(value);return Number.isNaN(d.getTime())?"—":d.toLocaleString("en-IN",{timeZone:"Asia/Kolkata",dateStyle:"medium",timeStyle:"short"});};
function cell(row,text){const td=document.createElement("td");td.textContent=text;row.append(td);return td;}
function badge(td,text){const el=document.createElement("span");el.className="pill "+(text==="High"?"high":"review");el.textContent=text;td.append(el);}
function note(td,text){const el=document.createElement("span");el.className="note";el.textContent=text;td.append(el);}
function empty(parent,txt){const row=document.createElement("tr");const td=cell(row,txt);td.colSpan=11;td.className="empty";parent.append(row);}
function bars(id,counts,labels={}){const el=$(id);el.replaceChildren();const max=Math.max(1,...Object.values(counts));for(const [key,count] of Object.entries(counts)){const row=document.createElement("div");row.className="barline";const label=document.createElement("span");label.textContent=labels[key]||key;const track=document.createElement("div");track.className="bar-track";const fill=document.createElement("div");fill.className="bar-fill";fill.style.width=(count/max*100)+"%";track.append(fill);const n=document.createElement("span");n.className="num";n.textContent=count;row.append(label,track,n);el.append(row);}}
function reference(td,e){
  if(!e.link){td.textContent="Unavailable";return;}
  let url;try{url=new URL(e.link);}catch{td.textContent="Unavailable";return;}
  const officialQuery=(e.kind==="cert-in"&&url.hostname==="www.cert-in.org.in"&&url.pathname==="/s2cMainServlet"&&/^\?VLCODE=CIAD-\d{4}-\d{4,6}&pageid=PUBVLNOTES02$/.test(url.search))||(e.kind==="rss"&&["rbi.org.in","www.rbi.org.in"].includes(url.hostname)&&/^\/Scripts\/(?:BS_PressReleaseDisplay|NotificationUser|BS_ViewMasDirections)\.aspx$/i.test(url.pathname)&&/^\?(?:prid|id)=\d+$/i.test(url.search));
  if(!["http:","https:"].includes(url.protocol)||url.username||url.password||(url.search&&!officialQuery)||url.hash){td.textContent="Unavailable";return;}
  if(["onion-rss","onion-report"].includes(e.kind)){
    if(!/^[a-z2-7]{56}\.onion$/.test(url.hostname)){td.textContent="Unavailable";return;}
    const button=document.createElement("button");button.className="secondary";button.textContent="Copy reference";button.addEventListener("click",async()=>{try{await navigator.clipboard.writeText(url.href);button.textContent="Copied";}catch{window.prompt("Copy authorized report reference:",url.href);}});td.append(button);return;
  }
  if(url.protocol!=="https:"||e.kind==="telegram"&&(url.hostname!=="t.me"||!/^\/[A-Za-z][A-Za-z0-9_]{4,31}\/\d+$/.test(url.pathname))){td.textContent="Unavailable";return;}
  if(e.kind==="ransomware-live" && !["ransomware.live","www.ransomware.live"].includes(url.hostname)){td.textContent="Unavailable";return;}
  if(e.kind==="socradar" && !["ransomware.socradar.io","platform.socradar.com"].includes(url.hostname)){td.textContent="Unavailable";return;}
  if(!["telegram","rss","cert-in","ransomware-live","socradar"].includes(e.kind)){td.textContent="Unavailable";return;}
  const a=document.createElement("a");a.href=url.href;a.target="_blank";a.rel="noopener noreferrer";a.textContent=["ransomware-live","socradar"].includes(e.kind)?"Provider overview":"Open report";td.append(a);
}
function names(members,k){return [...new Set(members.map(m=>m[k]).filter(Boolean))].join(" · ")||"Not provided";}
function providerReference(m,field){
  const raw=m[field+"_url"];
  if(!raw||raw.length>1000||!/^https:\/\/[A-Za-z0-9.-]+\/[A-Za-z0-9_=/.-]+$/.test(raw)||/\/(?:\.{1,2})(?:\/|$)/.test(raw))return "";
  let url;try{url=new URL(raw);}catch{return "";}
  if(url.protocol!=="https:"||url.username||url.password||url.port||url.search||url.hash)return "";
  let pattern;
  if(m.kind==="ransomware-live"&&["www.ransomware.live","ransomware.live"].includes(url.hostname))pattern=field==="victim"?/^\/id\/[A-Za-z0-9_-]{4,768}={0,2}\/?$/:/^\/groups?\/[A-Za-z0-9_-]{1,100}\/?$/;
  else if(m.kind==="socradar"&&["platform.socradar.com","ransomware.socradar.io"].includes(url.hostname))pattern=field==="victim"?/^\/(?:incidents|alerts|reports)\/[A-Za-z0-9_-]{1,160}\/?$/:/^\/(?:groups|threat-actors)\/[A-Za-z0-9_-]{1,100}\/?$/;
  return pattern&&pattern.test(url.pathname)?url.href:"";
}
function providerAnchor(parent,url,label){
  const a=document.createElement("a");a.href=url;a.target="_blank";a.rel="noopener noreferrer";a.textContent=label;parent.append(a);
}
function victimReports(td,members){
  const unique=new Map();
  for(const m of members){
    if(!m.victim)continue;
    const url=providerReference(m,"victim");
    const key=m.victim+"|"+m.kind+"|"+url;
    if(!unique.has(key))unique.set(key,{m,url});
  }
  for(const {m,url} of unique.values()){
    const item=document.createElement("div");item.className="research-link";
    if(url)providerAnchor(item,url,m.victim);else item.textContent=m.victim;
    note(item,url?(platform[m.kind]||m.kind)+" report":"Specific report link unavailable");
    td.append(item);
  }
  if(!unique.size)td.textContent="Not provided";
}
function groupReports(td,members){
  const seen=new Set();
  for(const m of members){
    if(!m.actor)continue;
    const url=providerReference(m,"group"),key=m.actor+"|"+url;
    if(seen.has(key))continue;
    seen.add(key);
    const item=document.createElement("div");item.className="research-link";
    if(url){providerAnchor(item,url,m.actor+" profile");note(item,platform[m.kind]||m.kind);}
    {
      const b=document.createElement("button");b.className="secondary group-search";b.textContent="Reports: "+m.actor;
      b.title="Search reports for this group";b.addEventListener("click",()=>{$("q").value=m.actor;render();});item.append(b);
      if(!url)note(item,"Provider profile unavailable");
    }
    td.append(item);
  }
  if(!seen.size)td.textContent="Not available";
}
function defensiveResearch(td,members){
  const seen=new Set();
  for(const m of members){
    if(!m.research_url||!m.actor)continue;
    let url;try{url=new URL(m.research_url);}catch{continue;}
    if(url.protocol!=="https:"||url.hostname!=="attack.mitre.org"||url.username||url.password||url.search||url.hash||!/^\/(?:groups\/(?:G\d{4}\/)?|software\/S\d{4}\/)$/.test(url.pathname)||seen.has(url.href))continue;
    seen.add(url.href);
    const a=document.createElement("a");a.href=url.href;a.target="_blank";a.rel="noopener noreferrer";a.textContent=(url.pathname==="/groups/"?"MITRE directory":url.pathname.startsWith("/groups/")?"MITRE group profile":"MITRE malware profile")+" · "+m.actor;
    const item=document.createElement("div");item.className="research-link";item.append(a);td.append(item);
  }
  if(!seen.size)td.textContent="Not available";
}
function render(){
  const q=$("q").value.trim().toLowerCase(),category=$("category").value,signal=$("signal").value,kind=$("kind").value,days=Number($("days").value);
  const matches=entries.filter(e=>(!q||[e.source,e.categories,e.regions,e.sectors,e.victim,e.actor,e.headline,e.institutions,e.signals,e.evidence_type].join(" ").toLowerCase().includes(q))&&(!category||e.categories.split(", ").includes(category))&&(!signal||(e.signals||"").split(", ").includes(signal))&&(!kind||e.kind===kind)&&(!days||new Date(e.seen).getTime()>=Date.now()-days*86400000));
  const byId=new Map();matches.forEach((e,i)=>{const id=/^[a-f0-9]{64}$/.test(e.incident_id||"")?e.incident_id:"row-"+i;const key=id+"-"+e.demo;if(!byId.has(key))byId.set(key,[]);byId.get(key).push(e);});const groups=[...byId.values()];
  $("total").textContent=groups.length;$("incident-detail").textContent=matches.length+" reports · "+groups.filter(g=>new Set(g.map(e=>e.kind)).size>1).length+" cross-platform candidates";$("high").textContent=matches.filter(e=>e.priority==="High").length;$("sources").textContent=new Set(matches.map(e=>e.source)).size;$("loaded").textContent=entries.length;
  bars("categories",Object.fromEntries(categories.map(c=>[c,matches.filter(e=>e.categories.split(", ").includes(c)).length])));bars("platforms",Object.fromEntries(Object.keys(platform).map(k=>[k,matches.filter(e=>e.kind===k).length])),platform);
  $("results").textContent="Showing "+Math.min(groups.length,1000)+" of "+groups.length+" potential incidents · "+matches.length+" matching reports";
  $("events").replaceChildren();if(!groups.length)empty($("events"),"No matching reports. Import a CSV or load labeled demo data.");
  for(const group of groups.slice(0,1000)){
    const e=group[0],row=document.createElement("tr"),vals=k=>[...new Set(group.flatMap(v=>v[k].split(", ")))].join(", "),kinds=[...new Set(group.map(v=>v.kind))];
    const date=cell(row,fmt(e.seen));if(e.published)note(date,"Published "+fmt(e.published));const threat=cell(row,vals("categories"));const signals=[...new Set(group.flatMap(m=>(m.signals||"").split(", ")).filter(Boolean))];if(signals.length)note(threat,signals.join(" · "));const institutions=[...new Set(group.flatMap(m=>(m.institutions||"").split(", ")).filter(Boolean))];if(institutions.length)note(threat,"Mentioned: "+institutions.join(" · "));if(e.headline)note(threat,e.headline);victimReports(cell(row,""),group);cell(row,names(group,"actor"));groupReports(cell(row,""),group);defensiveResearch(cell(row,""),group);cell(row,vals("regions"));cell(row,vals("sectors"));const src=cell(row,kinds.map(k=>platform[k]||k).join(", "));note(src,group.length+" report"+(group.length===1?"":"s"));
    const pr=cell(row,"");badge(pr,group.some(m=>m.priority==="High")?"High":"Review");note(pr,kinds.length>1?"Possible cross-platform match":e.basis+(e.demo==="1"?" · SYNTHETIC":""));const td=cell(row,"");td.className="evidence";const details=document.createElement("details"),summary=document.createElement("summary");summary.textContent="View "+group.length+" reference"+(group.length===1?"":"s");details.append(summary);
    for(const m of group){const item=document.createElement("div");item.className="evidence-item";note(item,m.source+" · "+(platform[m.kind]||m.kind));note(item,fmt(m.published||m.seen));if(m.evidence_type)note(item,m.evidence_type);if(m.headline)note(item,m.headline);if(m.victim)note(item,"Reported victim: "+m.victim);if(m.actor)note(item,"Claimed group: "+m.actor);reference(item,m);details.append(item);}td.append(details);$("events").append(row);
  }
}
$("file").addEventListener("change",async()=>{
  const file=$("file").files[0];if(!file)return;
  try{if(file.size>10_000_000)throw Error("Choose a CSV under 10 MB.");const next=parseCsv(await file.text());entries=next;$("last").textContent="Imported "+fmt(new Date().toISOString());$("file-name").textContent=file.name+" · "+entries.length+" reports";$("import-error").textContent="";render();}
  catch(e){$("import-error").textContent=e.message;}
  $("file").value="";
});
$("demo").addEventListener("click",()=>{
  $("q").value="";$("category").value="";$("kind").value="";$("signal").value="";$("days").value="0";const now=new Date().toISOString();entries=[["Ransomware","Assam","Government","High"],["Financial fraud","India","Finance","Review"],["Data breach","Delhi NCR","Education","High"],["Malware","Maharashtra","Healthcare","Review"],["Cyber threat","India","Critical infrastructure","Review"]].map(([categories,regions,sectors,priority])=>({source:"Synthetic example",kind:"demo",published:now,seen:now,categories,regions,sectors,priority,basis:"Demonstration only",link:"",demo:"1",victim:categories==="Ransomware"?"Synthetic Example Ltd":"",actor:categories==="Ransomware"?"Synthetic group":""}));$("last").textContent="Synthetic demo — not real threat reports";$("file-name").textContent="";$("import-error").textContent="";render();
});
$("clear").addEventListener("click",()=>{entries=[];$("last").textContent="No report loaded";$("file-name").textContent="";$("import-error").textContent="";render();});
for(const id of ["q","category","signal","kind","days"])$(id).addEventListener(id==="q"?"input":"change",render);
render();
