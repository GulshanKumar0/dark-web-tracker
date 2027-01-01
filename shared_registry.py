"""Private, GitHub-authenticated source registry. No shared credentials or raw reports."""
from __future__ import annotations
import datetime as dt
import json
import os
from pathlib import Path
import shutil
import subprocess
import threading

REPO = "GulshanKumar0/india-cyber-watch-intelligence-db"
ISSUE_ID = 7422277470
OWNER_ID = 97238388
INITIAL_ID = 8270770714
HEADER = "ICW APPROVED SOURCES v1"
REGISTRY_URL = "https://github.com/" + REPO + "/issues/1"
QUEUE_URL = "https://github.com/" + REPO + "/issues"
KINDS = ("rss", "telegram", "onion-rss", "onion-report", "web-report")
MAX_SOURCES = 100
LOCK = threading.RLock()
STATE = {"sources": [], "status": "Not connected", "last_sync": "", "enabled": False}

def cli_path():
    names = ("gh.exe",) if os.name == "nt" else ("gh",)
    dirs = []
    if os.name == "nt":
        dirs += [Path(os.environ.get(k,"C:/Program Files")) / "GitHub CLI" for k in ("ProgramFiles","ProgramFiles(x86)")]
    cwd = Path.cwd().resolve()
    for part in os.environ.get("PATH","").split(os.pathsep):
        p = Path(part.strip('"'))
        if p.is_absolute() and p.resolve() != cwd:
            dirs.append(p)
    for d in dirs:
        for n in names:
            p = d / n
            if p.is_file():
                return str(p.resolve())
    return None

def gh_api(endpoint, payload=None):
    executable = cli_path()
    if not executable:
        raise ValueError("Install the official GitHub CLI, then run gh auth login --hostname github.com --web.")
    # API host, repository, method and path are fixed by caller. No shell or credential export.
    args = [executable, "api", "--hostname", "github.com", endpoint]
    if payload is not None:
        args += ["--method","POST","--input","-"]
    env = dict(os.environ)
    for key in ("GH_TOKEN","GITHUB_TOKEN","GH_ENTERPRISE_TOKEN","GITHUB_ENTERPRISE_TOKEN","GH_HOST","GH_REPO","GH_DEBUG"):
        env.pop(key,None)
    env.update(GH_PROMPT_DISABLED="1",GH_NO_UPDATE_NOTIFIER="1",GH_NO_EXTENSION_UPDATE_NOTIFIER="1")
    try:
        result=subprocess.run(args,input=json.dumps(payload).encode() if payload is not None else b"",
                              stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=env,timeout=35,
                              creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0),check=False)
        if result.returncode != 0 or len(result.stdout)>4_000_000:
            raise ValueError("GitHub access failed. Sign in with an invited GitHub account; check repository access.")
        return json.loads(result.stdout)
    except (OSError,subprocess.TimeoutExpired,json.JSONDecodeError):
        raise ValueError("GitHub registry unavailable. Check your CLI sign-in and connection.") from None

def validate_line(raw, address_validator):
    if not isinstance(raw,str) or len(raw)>800 or any(ord(c)<32 for c in raw):
        raise ValueError("Invalid source line.")
    try:
        kind,label,address,scope=[v.strip() for v in raw.split("|")]
    except ValueError:
        raise ValueError("Use kind | label | address | global.") from None
    if kind not in KINDS or not 1<=len(label)<=80 or scope!="global":
        raise ValueError("Use a supported reporting type, a label, and global scope.")
    # Keep metadata only; avoid URLs embedded in source labels.
    if not all(c.isalnum() or c in " .,&'’()-_+" for c in label):
        raise ValueError("Use a simple source name without links or markup.")
    address=address_validator(kind,address)
    return (kind,label,address,scope)

def owner_snapshot(comments, address_validator, previous_id):
    """Accept only a complete, unedited owner-authored snapshot of exact source lines."""
    candidates=[]
    for c in comments:
        if not isinstance(c,dict): continue
        user=c.get("user") or {}
        body=c.get("body")
        ident=c.get("id")
        if user.get("id")!=OWNER_ID or not isinstance(ident,int) or not isinstance(body,str):
            continue
        candidates.append(c)
    if not candidates:
        raise ValueError("No owner-approved registry snapshot is available.")
    newest=max(candidates,key=lambda c:c["id"])
    ident=newest["id"]
    if newest["body"].splitlines()[:1]!=[HEADER] or ident<max(INITIAL_ID,previous_id) or not newest.get("created_at") or newest.get("updated_at")!=newest.get("created_at"):
        raise ValueError("The owner registry snapshot was edited or rolled back; shared monitoring paused.")
    if len(newest["body"])>80_000:
        raise ValueError("Registry snapshot exceeds the size limit.")
    sources=[]
    seen=set()
    for line in newest["body"].splitlines()[1:]:
        if not line.strip() or line.lstrip().startswith("#"): continue
        parsed=validate_line(line,address_validator)
        key=(parsed[0],parsed[2].casefold())
        if key in seen:
            raise ValueError("Duplicate source in owner registry.")
        seen.add(key); sources.append(parsed)
        if len(sources)>MAX_SOURCES:
            raise ValueError("Approved registry exceeds 100 sources.")
    return ident,sources

def preferences(base):
    try:
        obj=json.loads((Path(base)/"shared-registry.json").read_text(encoding="utf-8"))
        return {"enabled":obj.get("enabled") is True,"last_id":max(0,int(obj.get("last_id",0)))}
    except (OSError,ValueError,TypeError,AttributeError):
        return {"enabled":False,"last_id":0}

def _save(base,enabled,last_id):
    path=Path(base)/"shared-registry.json"
    tmp=path.with_suffix(".tmp")
    tmp.write_text(json.dumps({"enabled":enabled,"last_id":last_id}),encoding="utf-8")
    os.replace(tmp,path)

def status(base):
    with LOCK:
        return {"enabled":preferences(base)["enabled"],"status":STATE["status"],"last_sync":STATE["last_sync"],
                "count":len(STATE["sources"]),"cli_installed":bool(cli_path()),
                "sources":[{"kind":s[0],"label":s[1]} for s in STATE["sources"]]}

def active_sources(base):
    with LOCK:
        if not preferences(base)["enabled"]: return []
        # Do not run a stale shared list indefinitely or after a failed refresh.
        try:
            age=(dt.datetime.now(dt.timezone.utc)-dt.datetime.fromisoformat(STATE["last_sync"])).total_seconds()
            if age>3600 or age<0: return []
        except (TypeError,ValueError): return []
        return STATE["sources"][:]

def disable(base):
    with LOCK:
        _save(base,False,preferences(base)["last_id"])
        STATE.update(sources=[],status="Shared monitoring disabled",last_sync="")
        return status(base)

def sync(base,address_validator,enable=False):
    with LOCK:
        prefs=preferences(base)
        if not (enable or prefs["enabled"]):
            return status(base)
        _save(base,True,prefs["last_id"])
        try:
            issue=gh_api("repos/"+REPO+"/issues/1")
            if not isinstance(issue,dict) or issue.get("id")!=ISSUE_ID or (issue.get("user") or {}).get("id")!=OWNER_ID:
                raise ValueError("Registry issue identity did not match.")
            comments=[]
            for page in range(1,11):
                items=gh_api("repos/"+REPO+"/issues/1/comments?per_page=100&page="+str(page))
                if not isinstance(items,list): raise ValueError("Registry comments were unavailable.")
                comments.extend(items)
                if len(items)<100: break
            else: raise ValueError("Registry history too large. Contact the owner.")
            ident,sources=owner_snapshot(comments,address_validator,prefs["last_id"])
            _save(base,True,ident)
            STATE.update(sources=sources,status="Owner-approved registry synced",last_sync=dt.datetime.now(dt.timezone.utc).isoformat())
        except (ValueError,OSError) as e:
            STATE.update(sources=[],status=str(e)[:200],last_sync="")
        return status(base)

def submit(data,address_validator):
    if data.get("authorized") is not True:
        raise ValueError("Confirm this is an authorized public reporting source.")
    if not all(isinstance(data.get(k),str) for k in ("kind","label","address")):
        raise ValueError("Enter a source type, name and URL.")
    fields=[data[k] for k in ("kind","label","address")]
    if any("|" in v or "\n" in v or "\r" in v for v in fields):
        raise ValueError("Use single-line source fields.")
    kind,label,address,scope=validate_line(" | ".join(fields+["global"]),address_validator)
    body="Candidate source for owner review only. Not approved for monitoring. Submitter confirms authorized public reporting.\n\n```text\n"+" | ".join((kind,label,address,scope))+"\n```\n\nDo not add credentials, stolen data, leaked files or private information."
    response=gh_api("repos/"+REPO+"/issues",{"title":"Source review: "+label,"body":body})
    number=response.get("number") if isinstance(response,dict) else None
    if not isinstance(number,int) or number<2:
        raise ValueError("GitHub did not return a submission number. Check your private queue before retrying.")
    return {"status":"Submitted to private GitHub queue; pending owner approval.","number":number,
            "url":"https://github.com/"+REPO+"/issues/"+str(number)}
