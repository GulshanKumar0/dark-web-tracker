"use strict";
const $ = id => document.getElementById(id);
const platform = {"rss":"Public RSS","telegram":"Telegram","onion-rss":"Onion RSS","ransomware-live":"Ransomware.live","socradar":"SOCRadar","demo":"Demo"};
let generation=0;
const params=()=>new URLSearchParams({q:$("q").value,category:$("category").value,kind:$("kind").value,days:$("days").value,demo:$("demo").checked?"1":"0"});
const fmt=value=>value?new Date(value).toLocaleString("en-IN",{timeZone:"Asia/Kolkata",dateStyle:"medium",timeStyle:"short"}):"—";
function cell(row,text){const td=document.createElement("td");td.textContent=text;row.append(td);return td;}
function badge(td,text){const el=document.createElement("span");el.className="pill "+text.toLowerCase();el.textContent=text;td.append(el);}
function note(td,text){const el=document.createElement("span");el.className="note";el.textContent=text;td.append(el);}
function empty(parent,cols,txt){const row=document.createElement("tr");const td=cell(row,txt);td.colSpan=cols;td.className="empty";parent.append(row);}
function bars(id,counts,labels={}){const el=$(id);el.replaceChildren();const max=Math.max(1,...Object.values(counts));for(const [key,count] of Object.entries(counts)){const row=document.createElement("div");row.className="barline";const label=document.createElement("span");label.textContent=labels[key]||key;const track=document.createElement("div");track.className="bar-track";const fill=document.createElement("div");fill.className="bar-fill";fill.style.width=(count/max*100)+"%";track.append(fill);const n=document.createElement("span");n.className="num";n.textContent=count;row.append(label,track,n);el.append(row);}}
function sourceLink(td,e){
  if(!e.link){td.textContent="Unavailable";return;}
  let url;try{url=new URL(e.link);}catch{td.textContent="Unavailable";return;}
  if(!["http:","https:"].includes(url.protocol)||url.username||url.password){td.textContent="Unavailable";return;}
  if(e.kind==="onion-rss"){const b=document.createElement("button");b.className="secondary";b.textContent="Copy onion link";b.addEventListener("click",async()=>{try{await navigator.clipboard.writeText(e.link);b.textContent="Copied";}catch{window.prompt("Copy authorized report reference:",e.link);}});td.append(b);note(td,"Open separately in Tor, if authorized.");return;}
  if(url.protocol!=="https:"){td.textContent="Unavailable";return;}
  const a=document.createElement("a");a.href=e.link;a.target="_blank";a.rel="noopener noreferrer";a.textContent=["ransomware-live","socradar"].includes(e.kind)?"Provider overview":"Open report";td.append(a);
}
function render(d){
  $("total").textContent=d.matching;$("high").textContent=d.high;$("sources").textContent=d.health.length;
  $("healthy").textContent=d.health.filter(s=>s.status==="OK").length+" online · "+d.health.filter(s=>s.status==="Error").length+" errors";
  $("added").textContent=d.state.added;$("interval").textContent=d.state.interval?"Automatic every "+d.state.interval+" sec":"Automatic scanning disabled";
  $("last").textContent="Last scan: "+fmt(d.state.last_scan);$("activity").textContent=d.state.running?"Scanning…":"Ready";
  $("activity").className="status"+(d.state.running?" running":"");$("scan").disabled=d.state.running; $("workspace").textContent="Config folder: "+d.workspace;
  bars("categories",d.category_counts);bars("platforms",d.source_counts,platform);
  $("results").textContent="Showing "+d.events.length+" of "+d.matching+" matching reports";
  $("events").replaceChildren();
  if(!d.events.length)empty($("events"),7,"No matching reports. Add approved sources, run a scan, or change your filters.");
  for(const e of d.events){const row=document.createElement("tr");const date=cell(row,fmt(e.seen));if(e.published)note(date,"Published "+fmt(e.published));cell(row,e.categories);cell(row,e.regions);cell(row,e.sectors);const src=cell(row,e.source);note(src,platform[e.kind]||e.kind);const pr=cell(row,"");badge(pr,e.priority);note(pr,e.basis+(e.demo?" · SYNTHETIC":""));sourceLink(cell(row,""),e);$("events").append(row);}
  $("health").replaceChildren();
  if(!d.health.length)empty($("health"),5,"No approved sources configured.");
  for(const h of d.health){const row=document.createElement("tr");cell(row,h.source);cell(row,platform[h.kind]||h.kind);badge(cell(row,""),h.status);cell(row,fmt(h.checked));cell(row,h.detail);$("health").append(row);}
  $("errors").textContent=[...new Set([d.state.error,...d.config_errors].filter(Boolean))].join("\n");
}
async function refresh(){const g=++generation;const args=params();$("export").href="/export.csv?"+args;try{const r=await fetch("/api/dashboard?"+args);if(!r.ok)throw Error("Dashboard unavailable");const data=await r.json();if(g===generation)render(data);}catch(e){if(g===generation)$("activity").textContent="Cannot connect";}}
$("scan").addEventListener("click",async()=>{try{$("scan").disabled=true;$("activity").textContent="Scan requested…";const r=await fetch("/api/scan",{method:"POST",headers:{"X-Watch-Action":"scan"}});if(!r.ok)throw Error("Scan unavailable");setTimeout(refresh,500);}catch{$("activity").textContent="Scan request failed";$("scan").disabled=false;}});
$("edit-sources").addEventListener("click",async()=>{try{const r=await fetch("/api/open-sources",{method:"POST",headers:{"X-Watch-Action":"scan"}});const d=await r.json();if(!r.ok)throw Error(d.error||"Unable to open sources");$("activity").textContent="Sources opened";}catch(e){$("errors").textContent=e.message;}});
for(const id of ["q","category","kind","days","demo"])$(id).addEventListener(id==="q"?"input":"change",refresh);
const publicInputs={"RANSOMWARE_ENABLED":"ransomware-enabled","SOCRADAR_ENABLED":"socradar-enabled","SOCRADAR_AUTOMATIC":"socradar-auto","SOCRADAR_COMPANY_ID":"socradar-company","SOCRADAR_API_URL":"socradar-url","SOCRADAR_AUTH_MODE":"socradar-auth","TELEGRAM_API_ID":"telegram-id"};
const secretInputs={"RANSOMWARE_LIVE_API_KEY":"ransomware-key","SOCRADAR_API_KEY":"socradar-key","TELEGRAM_API_HASH":"telegram-hash"};
const clearInputs={"RANSOMWARE_LIVE_API_KEY":"ransomware-clear","SOCRADAR_API_KEY":"socradar-clear","TELEGRAM_API_HASH":"telegram-clear"};
function statusPill(id,configured,text){
  const el=$(id);el.className="pill "+(configured?"ok":"pending");el.textContent=text;
}
function settingsMessage(text,good){const el=$("settings-message");el.textContent=text;el.className=good?"settings-message-ok":"settings-message-error";}
function fillSettings(data){
  for(const [key,id] of Object.entries(publicInputs)){const el=$(id),val=data.values[key]||"";if(el.type==="checkbox")el.checked=["1","true","yes","on"].includes(val.toLowerCase());else el.value=val;}
  for(const [key,id] of Object.entries(secretInputs)){const el=$(id);el.value="";el.placeholder=data.configured[key]?"Saved — enter to replace":"Enter credential";$(clearInputs[key]).checked=false;}
  statusPill("ransomware-key-status",data.configured.RANSOMWARE_LIVE_API_KEY,data.configured.RANSOMWARE_LIVE_API_KEY?"Key saved":"No key");
  statusPill("socradar-key-status",data.configured.SOCRADAR_API_KEY,data.configured.SOCRADAR_API_KEY?"Key saved":"No key");
  const tele=data.configured.TELEGRAM_API_HASH&&!!data.values.TELEGRAM_API_ID;
  statusPill("telegram-key-status",tele,data.telegram_session?"Session saved":tele?"Keys saved":"Not configured");
  $("settings-path").textContent="Local file: "+data.config_path;
  $("settings-overrides").textContent=data.environment_overrides.length?"System environment overrides: "+data.environment_overrides.join(", "):"Stored keys are not displayed again.";
}
async function loadSettings(){try{const r=await fetch("/api/settings");if(!r.ok)throw Error("Cannot read local settings.");fillSettings(await r.json());}catch(e){settingsMessage(e.message,false);}}
$("settings-form").addEventListener("submit",async event=>{
  event.preventDefault();
  const values={},clear=[];
  for(const [key,id] of Object.entries(publicInputs)){const el=$(id);values[key]=el.type==="checkbox"?(el.checked?"1":"0"):el.value.trim();}
  for(const [key,id] of Object.entries(secretInputs)){if($(id).value)values[key]=$(id).value;if($(clearInputs[key]).checked)clear.push(key);}
  if(values.SOCRADAR_ENABLED==="1"&&!values.SOCRADAR_API_URL){settingsMessage("Copy a read-only SOCRadar API endpoint from your API Reference first.",false);return;}
  $("save-settings").disabled=true;
  try{const r=await fetch("/api/settings",{method:"POST",headers:{"X-Watch-Action":"scan","Content-Type":"application/json"},body:JSON.stringify({values,clear})});const data=await r.json();if(!r.ok)throw Error(data.error||"Unable to save.");fillSettings(data);settingsMessage("Saved locally. Click Run to collect from enabled sources.",true);refresh();}
  catch(e){settingsMessage(e.message,false);}finally{$("save-settings").disabled=false;}
});
$("telegram-login").addEventListener("click",async()=>{
  try{const r=await fetch("/api/telegram-login",{method:"POST",headers:{"X-Watch-Action":"scan"}});const d=await r.json();if(!r.ok)throw Error(d.error||"Telegram login unavailable.");settingsMessage(d.status,true);}catch(e){settingsMessage(e.message,false);}
});
loadSettings();

refresh();setInterval(refresh,5000);
