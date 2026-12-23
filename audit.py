"""Azure DevOps Services read-only dependency auditor. No pipeline code is executed."""
import csv, getpass, json, os, posixpath, re, sys, time, uuid
from pathlib import Path
from urllib.parse import quote
import httpx, yaml
from mcp.server.fastmcp import FastMCP

ORG = "fcbtdev"
PROJECT = "REST Services"
GROUP = "Global Build Variables"
KEYS = ("MsBuild", "MsTest", "Nuget")
HOME = Path(os.getenv("LOCALAPPDATA", Path.home())) / "ADO-Audit"
TOKEN = HOME / (ORG + ".bin")
ROOT = Path(__file__).resolve().parent
mcp = FastMCP("ado-audit")

def setup():
    import win32crypt
    HOME.mkdir(parents=True, exist_ok=True)
    pat = getpass.getpass("Read-only Azure DevOps PAT for " + ORG + " (hidden): ").strip()
    if not pat:
        raise SystemExit("Empty token")
    TOKEN.write_bytes(win32crypt.CryptProtectData(pat.encode(), ORG, None,None,None,1))
    server = {"type":"stdio","command":sys.executable,"args":[str(Path(__file__).resolve())],"tools":["*"]}
    for name,key in [(".mcp.json","mcpServers"),("legacy-mcp.json","servers")]:
        file = ROOT / name
        file.parent.mkdir(exist_ok=True)
        if file.exists():
            print("Keeping existing",file)
        else:
            file.write_text(json.dumps({key:{"ado-audit":server}},indent=2),encoding="utf8")
    print("Configured. Run .venv\\Scripts\\python.exe audit.py check")

def client():
    if not TOKEN.exists():
        raise ValueError("Run setup.cmd first")
    import win32crypt
    token = win32crypt.CryptUnprotectData(TOKEN.read_bytes(),None,None,None,1)[1].decode()
    return httpx.Client(auth=("",token),timeout=30,follow_redirects=False,
                        headers={"Accept":"application/json"})

def enc(s):
    if str(s) in (".","..",""):
        raise ValueError("Invalid path segment")
    return quote(str(s),safe="")

class API:
    def __init__(self,c,project):
        self.c=c
        self.base="https://dev.azure.com/"+enc(ORG)+"/"+(enc(project)+"/" if project else "")
        self.cache={}

    def get(self,endpoint,raw=False,**params):
        path=endpoint
        base=self.base.replace("https://dev.","https://vsrm.dev.") if path.startswith("release/") else self.base
        for delay in (1,2,4):
            r=self.c.get(base+"_apis/"+path,params={"api-version":"7.1",**params})
            if r.status_code not in (429,502,503,504): break
            time.sleep(delay)
        if r.status_code!=200 or "html" in r.headers.get("content-type",""):
            raise ValueError(f"HTTP {r.status_code} on {path}. Check PAT, project and permissions.")
        return (r.text if raw else r.json()),r.headers.get("x-ms-continuationtoken")

    def pages(self,path,**params):
        seen=set()
        while True:
            data,t=self.get(path,**params)
            yield from data["value"]
            if not t: break
            if t in seen: raise ValueError("Repeated page token")
            seen.add(t)
            params["continuationToken"]=t

    def groups(self):
        return [g for g in self.pages("distributedtask/variablegroups",groupName=GROUP)
                if g["name"].casefold()==GROUP.casefold()]

    def file(self,repo,branch,path):
        key=repo,branch,path
        if key not in self.cache:
            if not branch or branch.startswith("refs/") and not branch.startswith("refs/heads/"):
                raise ValueError("Unsupported ref")
            self.cache[key]=self.get("git/repositories/"+enc(repo)+"/items",False,path=path,
                **{"versionDescriptor.version":branch.removeprefix("refs/heads/"),
                   "versionDescriptor.versionType":"branch","includeContent":"true"})[0]["content"]
        return self.cache[key]

def values(group):
    result={}
    for name,obj in group.get("variables",{}).items():
        for key in KEYS:
            if name.lower()==key.lower() and not obj.get("isSecret") and isinstance(obj.get("value"),str):
                result[key]=obj["value"]
    return result

def normalized(s):
    return s.casefold().replace("/","\\").replace("\\\\","\\")

def hits(line,paths):
    for k in KEYS:
        if re.search(r"\$\(\s*"+k+r"\s*\)|\bvariables\s*(?:\.\s*|\[\s*['\"])"+k+r"\b",line,re.I):
            yield k,"variable reference"
        if re.search(r"%"+k+r"%|\$(?:env:|\{(?:env:)?)?"+k+r"\b",line,re.I):
            yield k,"possible environment reference"
        if paths.get(k) and normalized(paths[k]) in normalized(line):
            yield k,"literal value"

def scan(api,project,paths,gid):
    rows=[]
    counts={"YAML":0,"Classic Build":0,"Classic Release":0}
    kind=name=url=""
    def add(where,what,key=""):
        rows.append(dict(project=project,pipeline=name,type=kind,url=url,location=where,
                         evidence=what,variable=key))
    def inspect_text(text,where):
        for n,line in enumerate(text.splitlines(),1):
            if line.lstrip().startswith("#"): continue
            for k,h in hits(line,paths): add(f"{where}:{n}",h,k)

    def inspect_file(path,parent="/",depth=0):
        if not isinstance(path,str) or any(c in path for c in ("@","$","..\\",":")) or depth>20:
            add(parent,"unresolved file or external template")
            return
        path=posixpath.normpath(posixpath.join(posixpath.dirname(parent),path.replace("\\","/")))
        if path in visited: return
        visited.add(path)
        try:
            text=api.file(repo,branch,path)
            inspect_text(text,path)
            if path.lower().endswith((".ps1",".cmd",".bat",".sh",".py")): return
            doc=yaml.safe_load(text)
            source_stack.append(path)
            try: walk(doc,path,depth,True)
            finally: source_stack.pop()
        except Exception:
            add(path,"unresolved file or YAML parse error")

    def walk(obj,loc,depth=0,is_yaml=False):
        if isinstance(obj,(list,dict)):
            if id(obj) in seen: return
            seen[id(obj)]=obj
        if isinstance(obj,list):
            for i,x in enumerate(obj): walk(x,f"{loc}[{i}]",depth,is_yaml)
        elif isinstance(obj,dict):
            if str(obj.get("group","")).casefold()==GROUP.casefold():
                add(loc,"group linked")
            elif "group" in obj and "$" in str(obj["group"]): add(loc,"dynamic group unresolved")
            for g in obj.get("variableGroups",[]) or []:
                if str(g.get("id") if isinstance(g,dict) else g)==str(gid) and gid is not None:
                    add(loc,"group linked")
            task=obj.get("task")
            task=task if isinstance(task,dict) else obj
            if str(task.get("definitionType","")).lower()=="metatask":
                tid=task.get("id") or task.get("taskId")
                if tid and tid not in groups_seen:
                    groups_seen.add(tid)
                    try:
                        group=api.get("distributedtask/taskgroups/"+enc(tid))[0]
                        walk(group.get("value",group),loc+".taskGroup."+tid,depth+1)
                    except Exception:
                        add(loc,"task group unresolved")
                elif not tid: add(loc,"task group unresolved")
            if "variables" in obj:
                v=obj["variables"]
                keys=list(v) if isinstance(v,dict) else [x.get("name") for x in v if isinstance(x,dict)] if isinstance(v,list) else []
                for k in KEYS:
                    if any(str(x).lower()==k.lower() for x in keys): add(loc,"local definition or override",k)
            if obj.get("isSecret"): return
            for field,x in obj.items():
                if field in ("_links","url","description","comment"): continue
                if is_yaml and field in ("template","filePath","scriptPath") and isinstance(x,str):
                    inspect_file(x,source_stack[-1] if field=="template" else "/",depth+1)
                walk(x,f"{loc}.{field}",depth,is_yaml)
        elif isinstance(obj,str) and not is_yaml:
            inspect_text(obj,loc)

    for category in ("build","release"):
        endpoint=category+"/definitions"
        kind=category
        name=url=""
        try: definitions=list(api.pages(endpoint))
        except Exception:
            add(endpoint,"inventory unavailable")
            continue
        for item in definitions:
            name=item["name"]
            number=str(item["id"])
            kind="Classic Release" if category=="release" else "Classic Build"
            url=api.base+("_releaseDefinition?definitionId=" if category=="release" else "_build?definitionId=")+number
            visited,seen,source_stack,groups_seen=set(),{},[],set()
            start=len(rows)
            try:
                d=api.get(endpoint+"/"+enc(number))[0]
                process=d.get("process") or {}
                path=process.get("yamlFilename")
                if path or process.get("type")==2: kind="YAML"
                counts[kind]+=1
                walk(d,"definition")
                if kind=="YAML":
                    r=d["repository"]
                    if r.get("type")!="TfsGit" or not path: add("repository","unsupported YAML source")
                    else:
                        repo,branch=r["id"],r.get("defaultBranch")
                        inspect_file(path)
                if len(rows)==start: add("definition","no match in inspected content")
            except Exception:
                add("definition","inspection incomplete")
    return counts,rows

def inventory(c,project):
    groups=API(c,project).groups()
    if len(groups)!=1:
        raise ValueError("Expected one visible Global Build Variables group in "+project)
    g=groups[0]
    return {"project":project,"group":GROUP,"id":g["id"],"paths":values(g),
            "hidden_or_missing":[k for k in KEYS if k not in values(g)]}

@mcp.tool()
def check_connection() -> dict:
    """Read the three approved non-secret build paths from REST Services."""
    with client() as c:
        return inventory(c,PROJECT)

def safe(v):
    s=str(v)
    return "'"+s if s.lstrip().startswith(("=","+","-","@")) or s.startswith(("\r","\t","\n")) else s

def run(c,project):
    origin=inventory(c,PROJECT)
    projects=[project] if project!="*" else [p["name"] for p in API(c,"").pages("projects")]
    rows=[]
    totals={}
    warnings=[]
    if origin["hidden_or_missing"]: warnings.append("Unavailable source variables: "+str(origin["hidden_or_missing"]))
    for p in projects:
        api=API(c,p)
        gid=None
        paths=origin["paths"].copy()
        if p==PROJECT:
            gid=origin["id"]
        else:
            try:
                gs=api.groups()
                if len(gs)==1:
                    gid=gs[0]["id"]
                    local=values(gs[0])
                    if local!=paths: warnings.append(p+": same-name group differs. Literal checks use REST Services paths.")
                else: warnings.append(p+": no unique visible group. Classic group IDs cannot be matched.")
            except Exception: warnings.append(p+": group inventory unavailable")
        counts,found=scan(api,p,paths,gid)
        totals[p]=counts
        rows.extend(found)
    for warning in warnings:
        rows.append(dict(project="",pipeline="",type="",url="",location="inventory",evidence=warning,variable=""))
    HOME.mkdir(parents=True,exist_ok=True)
    dest=HOME/("audit-"+uuid.uuid4().hex+".csv")
    with dest.open("x",encoding="utf-8-sig",newline="") as f:
        writer=csv.writer(f)
        writer.writerow(["Project","Pipeline","Type","URL","Location","Evidence","Variable"])
        for row in rows: writer.writerow(map(safe,row.values()))
    matches=[r for r in rows if r["evidence"]!="no match in inspected content"]
    return {"source":origin,"definitions":totals,"report":str(dest),"total_rows":len(rows),
            "warnings":warnings,"first_findings":matches[:20],
            "note":"Static candidates only. Check all CSV rows for gaps, overrides and conditional references."}

@mcp.tool()
def audit_pipelines(project:str=PROJECT) -> dict:
    """Scan one fcbtdev project or '*' for all visible projects. Writes local CSV. Source paths always come from REST Services."""
    with client() as c:
        return run(c,project)

@mcp.tool()
def report_page(report_id:str,offset:int=0,contains:str="") -> dict:
    """Read up to 40 rows of a generated CSV. Use its filename, e.g. audit-<32 hex digits>.csv. Optional substring filter."""
    if not re.fullmatch(r"audit-[a-f0-9]{32}\.csv",report_id) or offset<0:
        raise ValueError("Invalid report ID or offset")
    with (HOME/report_id).open(encoding="utf-8-sig",newline="") as f:
        rows=[r for r in csv.DictReader(f) if contains.lower() in " ".join(r.values()).lower()]
    return {"total":len(rows),"rows":rows[offset:offset+40]}

if __name__=="__main__":
    args=sys.argv[1:]
    if not args: mcp.run(transport="stdio")
    elif args==["setup"]: setup()
    elif args==["check"]: print(json.dumps(check_connection(),indent=2))
    elif args[0]=="scan":
        result=audit_pipelines(args[1] if len(args)>1 else PROJECT)
        result.pop("first_findings")
        print(json.dumps(result,indent=2))
    else: raise SystemExit("Use setup, check or scan [project]")
