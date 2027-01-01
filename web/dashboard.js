"use strict";
const $ = id => document.getElementById(id);
// Remember only panel open/closed preferences, never settings, reports or credentials.
function initAccordions(){
  const panels=[...document.querySelectorAll("details[data-remember]")];
  for(const panel of panels){
    const key="icw:local:panel:"+panel.id;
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
let generation=0,page=1;
const params=()=>new URLSearchParams({q:$("q").value,category:$("category").value,kind:$("kind").value,signal:$("signal").value,region:$("region").value,page:String(page),days:$("days").value,demo:$("demo").checked?"1":"0"});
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
  if(["onion-rss","onion-report"].includes(e.kind)){const b=document.createElement("button");b.className="secondary";b.textContent="Copy onion link";b.addEventListener("click",async()=>{try{await navigator.clipboard.writeText(e.link);b.textContent="Copied";}catch{window.prompt("Copy authorized report reference:",e.link);}});td.append(b);note(td,"Open separately in Tor, if authorized.");return;}
  if(url.protocol!=="https:"){td.textContent="Unavailable";return;}
  const a=document.createElement("a");a.href=e.link;a.target="_blank";a.rel="noopener noreferrer";a.textContent=["ransomware-live","socradar"].includes(e.kind)?"Provider overview":"Open report";td.append(a);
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
      b.title="Search reports for this group";b.addEventListener("click",()=>{$("q").value=m.actor;page=1;refresh();});item.append(b);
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
function render(d){
  $("operator-badge").textContent="Currently used by "+d.operator;
  if(!$("operator-name").value && document.activeElement!==$("operator-name"))$("operator-name").value=d.operator;
  if($("region").options.length===1){for(const name of d.region_options||[]){const opt=document.createElement("option");opt.value=name;opt.textContent=name;$("region").append(opt);}}
  page=d.page; $("page-status").textContent="Page "+page+" of "+d.pages;$("prev-page").disabled=page<=1;$("next-page").disabled=page>=d.pages;
  $("total").textContent=d.incidents;$("incident-detail").textContent=d.matching+" reports · "+d.correlated+" cross-platform candidates";$("high").textContent=d.high;$("sources").textContent=d.health.length;
  $("healthy").textContent=d.health.filter(s=>s.status==="OK").length+" online · "+d.health.filter(s=>s.status==="Error").length+" errors";
  $("added").textContent=d.state.added;$("interval").textContent=d.state.interval?"Automatic every "+d.state.interval+" sec":"Automatic scanning disabled";
  $("last").textContent="Last scan: "+fmt(d.state.last_scan);$("activity").textContent=d.state.running?"Scanning…":"Ready";
  $("activity").className="status"+(d.state.running?" running":"");$("scan").disabled=d.state.running; $("workspace").textContent="Config folder: "+d.workspace;
  bars("categories",d.category_counts);bars("platforms",d.source_counts,platform);
  $("results").textContent="Showing "+d.groups.length+" of "+d.incidents+" potential incidents · "+d.matching+" matching reports · "+d.stored+" non-demo reports stored";
  const openGroups=new Set(Array.from($("events").querySelectorAll("details[open]")).map(d=>d.dataset.group));
  $("events").replaceChildren();
  if(!d.groups.length)empty($("events"),11,"No matching reports. Add approved sources, run a scan, or change your filters.");
  for(const g of d.groups){
    const members=g.members,e=members[0],row=document.createElement("tr"),values=k=>[...new Set(members.flatMap(v=>v[k].split(", ")))].join(", ");
    const date=cell(row,fmt(g.seen));if(e.published)note(date,"Published "+fmt(e.published));
    const threat=cell(row,values("categories"));const signals=[...new Set(members.flatMap(m=>(m.signals||"").split(", ")).filter(Boolean))];if(signals.length)note(threat,signals.join(" · "));const institutions=[...new Set(members.flatMap(m=>(m.institutions||"").split(", ")).filter(Boolean))];if(institutions.length)note(threat,"Mentioned: "+institutions.join(" · "));if(e.headline)note(threat,e.headline);victimReports(cell(row,""),members);cell(row,names(members,"actor"));groupReports(cell(row,""),members);defensiveResearch(cell(row,""),members);cell(row,values("regions"));cell(row,values("sectors"));
    const src=cell(row,g.platforms.map(k=>platform[k]||k).join(", "));note(src,members.length+" report"+(members.length===1?"":"s"));
    const pr=cell(row,"");badge(pr,g.priority);note(pr,g.correlated?"Possible cross-platform match":e.basis+(e.demo?" · SYNTHETIC":""));
    const dest=cell(row,"");dest.className="evidence";
    const details=document.createElement("details"),summary=document.createElement("summary");details.dataset.group=g.id;details.open=openGroups.has(g.id);summary.textContent="View "+members.length+" reference"+(members.length===1?"":"s");details.append(summary);
    for(const m of members){const item=document.createElement("div");item.className="evidence-item";note(item,m.source+" · "+(platform[m.kind]||m.kind));note(item,fmt(m.published||m.seen));if(m.evidence_type)note(item,m.evidence_type);if(m.headline)note(item,m.headline);if(m.victim)note(item,"Reported victim: "+m.victim);if(m.actor)note(item,"Claimed group: "+m.actor);sourceLink(item,m);details.append(item);}
    dest.append(details);$("events").append(row);
  }
  const tg=d.telegram_live;$("tg-status").textContent=tg.status;$("tg-status").className="pill "+(tg.active?"ok":"pending");
  $("tg-counts").textContent=tg.channels+" channels · "+tg.received+" live posts · "+tg.added+" new matches";
  $("tg-start").disabled=tg.active;$("tg-stop").disabled=!tg.active;$("tg-public-watch").disabled=tg.active;
  if(tg.active)$("tg-public-watch").checked=!!tg.watch_public;
  if(tg.watch_public)$("tg-counts").textContent+=" · "+tg.discovered+" additional public channels seen";
  if(!$("exam-query").options.length)for(const phrase of d.exam_queries||[]){const opt=document.createElement("option");opt.value=phrase;opt.textContent=phrase;$("exam-query").append(opt);}
  $("exam-search").disabled=!tg.active||tg.search_busy||!$("exam-query").options.length;
  $("exam-search-status").textContent=tg.search_status;
  $("schedule-status").textContent=d.state.interval?"Every "+d.state.interval+" sec":"Stopped";
  $("schedule-status").className="pill "+(d.state.interval?"ok":"pending");$("schedule-start").disabled=!!d.state.interval;$("schedule-stop").disabled=!d.state.interval;
  // Summaries are visible and updated even while their accordion is collapsed.
  const active=(tg.active?1:0)+(d.state.interval?1:0);
  statusPill("monitor-summary",active>0,active?active+" of 2 active":"Stopped");
  const online=d.health.filter(h=>h.status==="OK").length, errors=d.health.filter(h=>h.status==="Error").length;
  const issues=errors+d.config_errors.length+(d.state.error?1:0);
  statusPill("sources-summary",d.health.length>0,d.health.length+" configured");
  const summary=$("health-summary");
  summary.textContent=issues?online+" online · "+issues+" issue"+(issues===1?"":"s"):online+" online · "+(d.health.length-online)+" pending";
  summary.className="pill "+(issues?"error":d.health.length>0&&online===d.health.length?"ok":"pending");
  $("health").replaceChildren();
  if(!d.health.length)empty($("health"),5,"No approved sources configured.");
  for(const h of d.health){const row=document.createElement("tr");cell(row,h.source);cell(row,platform[h.kind]||h.kind);badge(cell(row,""),h.status);cell(row,fmt(h.checked));cell(row,h.detail);$("health").append(row);}
  $("errors").textContent=[...new Set([d.state.error,...d.config_errors].filter(Boolean))].join("\n");
}
async function refresh(){const g=++generation;const args=params();$("export").href="/export.csv?"+args;try{const r=await fetch("/api/dashboard?"+args);if(!r.ok)throw Error("Dashboard unavailable");const data=await r.json();if(g===generation)render(data);}catch(e){if(g===generation){$("activity").textContent="Cannot connect";const h=$("health-summary");h.textContent="Connection unavailable";h.className="pill error";}}}
$("scan").addEventListener("click",async()=>{try{$("scan").disabled=true;$("activity").textContent="Scan requested…";const r=await fetch("/api/scan",{method:"POST",headers:{"X-Watch-Action":"scan"}});if(!r.ok)throw Error("Scan unavailable");setTimeout(refresh,500);}catch{$("activity").textContent="Scan request failed";$("scan").disabled=false;}});
$("edit-sources").addEventListener("click",async()=>{try{const r=await fetch("/api/open-sources",{method:"POST",headers:{"X-Watch-Action":"scan"}});const d=await r.json();if(!r.ok)throw Error(d.error||"Unable to open sources");$("activity").textContent="Sources opened";}catch(e){$("errors").textContent=e.message;}});
for(const id of ["q","category","signal","kind","region","days","demo"])$(id).addEventListener(id==="q"?"input":"change",()=>{page=1;refresh();});
$("prev-page").addEventListener("click",()=>{page=Math.max(1,page-1);refresh();});$("next-page").addEventListener("click",()=>{page++;refresh();});
$("reset-filters").addEventListener("click",()=>{for(const id of ["q","category","signal","kind","region"])$(id).value="";$("days").value="0";$("demo").checked=false;page=1;refresh();});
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
  const count=Number(!!data.configured.RANSOMWARE_LIVE_API_KEY)+Number(!!data.configured.SOCRADAR_API_KEY)+Number(!!tele);
  statusPill("api-summary",count===3,count+" / 3 credentials configured");
  $("settings-path").textContent="Local file: "+data.config_path;
  $("settings-overrides").textContent=data.environment_overrides.length?"System environment overrides: "+data.environment_overrides.join(", "):"Stored keys are not displayed again.";
}
async function loadSettings(){try{const r=await fetch("/api/settings");if(!r.ok)throw Error("Cannot read local settings.");fillSettings(await r.json());}catch(e){settingsMessage(e.message,false);$("api-summary").textContent="Settings unavailable";$("api-summary").className="pill error";}}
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

const threatCats=["Ransomware","Data breach","Financial fraud","Malware","Cyber threat","Exam paper leak"];
const threatBoxes={};
for(const cat of threatCats){const label=document.createElement("label");label.className="field";label.textContent=cat+" phrases (one per line)";const t=document.createElement("textarea");t.rows=2;label.append(t);$("threat-keywords").append(label);threatBoxes[cat]=t;}
let revision="",recommended=[];
const lines=value=>value.split(/\r?\n/).map(v=>v.trim()).filter(Boolean);
function configFill(data){revision=data.revision;recommended=data.recommended_sources||[];$("add-recommended").disabled=!recommended.length;$("source-text").value=data.sources;$("region-keywords").value=data.rules.regions.join("\n");$("org-keywords").value=data.rules.organizations.map(a=>a.join(" | ")).join("\n");for(const cat of threatCats)threatBoxes[cat].value=(data.rules.threats[cat]||[]).join("\n");$("save-config").disabled=false;}
async function localPost(path,payload){const r=await fetch(path,{method:"POST",headers:{"Content-Type":"application/json","X-Watch-Action":"scan"},body:JSON.stringify(payload)});const d=await r.json();if(!r.ok)throw Error(d.error||"Request failed");return d;}
async function configLoad(){try{const r=await fetch("/api/configuration");if(!r.ok)throw Error("Cannot load saved configuration");configFill(await r.json());$("config-message").textContent="Loaded local configuration.";}catch(e){$("config-message").textContent=e.message;}}
$("load-config").addEventListener("click",configLoad);
$("add-recommended").addEventListener("click",()=>{
  const current=$("source-text").value;
  const key=line=>{const a=line.split("|").map(v=>v.trim());return a.length===4?a[0]+"|"+a[2].toLowerCase():"";};
  const used=new Set(lines(current).filter(x=>!x.startsWith("#")).map(key));
  const missing=recommended.filter(x=>!used.has(key(x)));
  if(missing.length){$("source-text").value=current.trimEnd()+"\n"+missing.join("\n")+"\n";$("config-message").textContent=missing.length+" sources added to the editor. Click Save sources & keywords to enable them.";}
  else $("config-message").textContent="All recommended sources are already in the editor.";
});
$("config-form").addEventListener("submit",async e=>{e.preventDefault();$("save-config").disabled=true;try{const rules={regions:lines($("region-keywords").value),threats:Object.fromEntries(threatCats.map(c=>[c,lines(threatBoxes[c].value)])),organizations:lines($("org-keywords").value).map(l=>l.split("|").map(v=>v.trim()).filter(Boolean))};const d=await localPost("/api/configuration",{revision,sources:$("source-text").value,rules});configFill(d);$("config-message").textContent="Saved locally. Rules apply to future scans; live channel list refreshes within the next catch-up cycle.";refresh();}catch(e){$("config-message").textContent=e.message;}finally{$("save-config").disabled=false;}});
for(const [id,action] of [["tg-start","telegram-start"],["tg-stop","telegram-stop"],["schedule-start","schedule-start"],["schedule-stop","schedule-stop"]])$(id).addEventListener("click",async()=>{try{const d=await localPost("/api/monitor",{action,interval:Number($("schedule-interval").value),watch_public:$("tg-public-watch").checked});$("monitor-message").textContent=d.status;refresh();}catch(e){$("monitor-message").textContent=e.message;}});
$("exam-search").addEventListener("click",async()=>{try{$("exam-search").disabled=true;await localPost("/api/monitor",{action:"exam-search",query:$("exam-query").value});refresh();}catch(e){$("exam-search-status").textContent=e.message;$("exam-search").disabled=false;}});
$("exam-filter").addEventListener("click",()=>{$("category").value="Exam paper leak";$("kind").value="";$("signal").value="";$("q").value="";$("region").value="";page=1;refresh();document.getElementById("reports").scrollIntoView({behavior:"smooth"});});
configLoad();

function renderShared(d){$("shared-summary").textContent=d.enabled?d.count+" approved":"Not enabled";$("shared-summary").className="pill "+(d.enabled&&d.last_sync?"ok":"pending");$("shared-status").textContent=d.status+(d.last_sync?" · "+fmt(d.last_sync):"")+(d.cli_installed?"":" · GitHub CLI needed");$("approved-list").replaceChildren();for(const item of d.sources){const li=document.createElement("li");li.textContent=item.label+" · "+(platform[item.kind]||item.kind);$("approved-list").append(li);}}
async function loadShared(){try{const r=await fetch("/api/shared-sources");if(!r.ok)throw Error("Registry status unavailable");renderShared(await r.json());}catch(e){$("shared-status").textContent=e.message;}}
for(const [id,action] of [["shared-sync","sync"],["shared-disable","disable"]])$(id).addEventListener("click",async()=>{try{$(id).disabled=true;$("shared-message").textContent=action==="sync"?"Checking private GitHub registry…":"";const d=await localPost("/api/shared-sources",{action});renderShared(d);$("shared-message").textContent=d.status;refresh();}catch(e){$("shared-message").textContent=e.message;}finally{$(id).disabled=false;}});
$("shared-form").addEventListener("submit",async e=>{e.preventDefault();$("shared-submit").disabled=true;try{const d=await localPost("/api/shared-sources",{action:"submit",kind:$("shared-kind").value,label:$("shared-label").value,address:$("shared-address").value,authorized:$("shared-authorized").checked});$("shared-message").textContent=d.status+" Issue #"+d.number;$("shared-address").value="";$("shared-label").value="";$("shared-authorized").checked=false;}catch(e){$("shared-message").textContent=e.message;}finally{$("shared-submit").disabled=false;}});
$("operator-form").addEventListener("submit",async e=>{e.preventDefault();try{const d=await localPost("/api/operator",{name:$("operator-name").value});$("operator-badge").textContent="Currently used by "+d.operator;$("shared-message").textContent="Local display name saved.";refresh();}catch(e){$("shared-message").textContent=e.message;}});
loadShared();setInterval(loadShared,15000);
