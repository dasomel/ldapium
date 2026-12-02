#!/usr/bin/env python3
"""Evidence-based OpenLDAP ITS#10664 watcher. Advisory only; never edits the carried patch."""
from __future__ import annotations
import argparse, difflib, os, re, subprocess, sys, tempfile, urllib.request, xml.etree.ElementTree as ET
from pathlib import Path

REPO=os.environ.get("GITHUB_REPOSITORY","dasomel/ldapium")
ISSUE=int(os.environ.get("TRACK_ISSUE","471"))
ITS_ID=10664
UPSTREAM="https://git.openldap.org/openldap/openldap.git"
SOURCE_PATH="servers/slapd/syncrepl.c"
MARKER=re.compile(r"<!-- upstream-its-deep-watch state: (.*?) -->")
TOKENS=("retry_diff","dni.mods","SLAP_ATTR_IXADD","syncrepl_diff_entry")

def run(args,cwd=None,capture=True):
    p=subprocess.run(args,cwd=cwd,text=True,stdout=subprocess.PIPE if capture else None,stderr=subprocess.PIPE if capture else None,check=True)
    return p.stdout.strip() if capture else ""

def fetch_its():
    with urllib.request.urlopen(f"https://bugs.openldap.org/show_bug.cgi?ctype=xml&id={ITS_ID}",timeout=30) as r:
        root=ET.fromstring(r.read())
    bug=root.find(".//bug")
    if bug is None or bug.get("error"): raise RuntimeError("Bugzilla returned no ITS record")
    def f(k): return (bug.findtext(k) or "").strip()
    assignee_node=bug.find("assigned_to")
    assignee=((assignee_node.get("name") or assignee_node.text or "unknown").strip()
              if assignee_node is not None else "unknown")
    if "@" in assignee: assignee="unknown"
    return {"status":f("bug_status") or "unknown","resolution":f("resolution") or "UNRESOLVED",
            "milestone":f("target_milestone") or "unknown","assignee":assignee,
            "updated":f("delta_ts") or "unknown","comments":str(len(bug.findall("long_desc")))}

def last_state():
    raw=run(["gh","api","--paginate",f"repos/{REPO}/issues/{ISSUE}/comments","--jq",'.[] | select(.user.login == "github-actions[bot]") | .body'])
    for body in reversed(raw.splitlines()):
        m=MARKER.search(body)
        if m:
            fields=dict(x.split("=",1) for x in m.group(1).split() if "=" in x)
            if re.fullmatch(r"[0-9a-f]{40}",fields.get("master","")): return fields
    return {}

def extract_function(source,label="retry_diff:"):
    """Return the enclosing C function, not the nested retry label block."""
    pos=source.find(label)
    if pos<0: raise ValueError(f"{label!r} not found")
    candidates=[]
    for m in re.finditer(r"\{",source[:pos]):
        start=m.start()
        prefix=source[max(0,start-1000):start]
        tail=re.split(r"[;}]",prefix)[-1].strip()
        # A function declarator has a return type and identifier before '(';
        # control-flow blocks (if/for/while/switch) do not satisfy this shape.
        if re.search(r"(?:^|\s)(?:[A-Za-z_]\w*\s+)+[*\s]*[A-Za-z_]\w*\s*\([^;{}]*\)\s*$",tail):
            candidates.append(start)
    for start in candidates:
        depth=0; i=start; state="code"
        while i<len(source):
            c=source[i]; n=source[i+1] if i+1<len(source) else ""
            if state=="code":
                if c=="/" and n=="*": state="comment"; i+=2; continue
                if c=="/" and n=="/": state="line"; i+=2; continue
                if c=='"': state="string"; i+=1; continue
                if c=="'": state="char"; i+=1; continue
                if c=="{": depth+=1
                elif c=="}":
                    depth-=1
                    if depth==0:
                        if i>=pos: return source[max(0,start-500):i+1]
                        break
            elif state=="comment" and c=="*" and n=="/": state="code"; i+=2; continue
            elif state=="line" and c=="\n": state="code"
            elif state in ("string","char"):
                if c=="\\": i+=2; continue
                if (state=="string" and c=='"') or (state=="char" and c=="'"): state="code"
            i+=1
    raise ValueError("could not identify enclosing C function for retry_diff label")

def analyze(before,after):
    old,new=extract_function(before),extract_function(after)
    diff=list(difflib.unified_diff(old.splitlines(),new.splitlines(),fromfile="previous/retry_diff",tofile="current/retry_diff",lineterm="",n=5))
    if not diff: return "NO_RELEVANT_CHANGE","retry_diff enclosing function is unchanged",[]
    changed="\n".join(x for x in diff if x.startswith(("+","-")) and not x.startswith(("+++","---")))
    touched=[t for t in TOKENS if t in changed]
    reset=any(x in changed for x in ("slap_entry2mods","slap_mods_free","diff_done"))
    flag="SLAP_ATTR_IXADD" in changed
    if reset and flag and "SLAP_ATTR_IXADD" in touched:
        status="POTENTIAL_FIX_REVIEW_REQUIRED"
        summary="retry_diff changed with modlist/attribute-flag handling signals; human review and regression proof required"
    elif touched: status="RELEVANT_CHANGE_REVIEW_REQUIRED"; summary="tracked retry_diff symbols changed; inspect diff manually"
    else: status="NO_RELEVANT_CHANGE"; summary="enclosing function changed, but no tracked retry_diff symbols changed"
    return status,summary,diff[:240]

def git_snapshot(work):
    run(["git","init","-q"],work); run(["git","remote","add","origin",UPSTREAM],work)
    run(["git","fetch","--quiet","--depth=100","origin","master"],work)
    sha=run(["git","rev-parse","FETCH_HEAD"],work); run(["git","checkout","--quiet","--detach",sha],work)
    return sha,Path(work,SOURCE_PATH).read_text(encoding="utf-8")

def git_branch_snapshot(work,branch):
    run(["git","fetch","--quiet","--depth=100","origin",branch],work)
    sha=run(["git","rev-parse","FETCH_HEAD"],work)
    return sha,run(["git","show",f"{sha}:{SOURCE_PATH}"],work)

def git_previous(work,sha):
    run(["git","fetch","--quiet","--depth=1","origin",sha],work)
    return run(["git","show",f"{sha}:{SOURCE_PATH}"],work)

def latest_release(work):
    run(["git","fetch","--quiet","--tags","--depth=1","origin"],work)
    nums=[]
    for tag in run(["git","tag","--list","OPENLDAP_REL_ENG_2_6_*"],work).splitlines():
        m=re.fullmatch(r"OPENLDAP_REL_ENG_2_6_(\d+)",tag)
        if m: nums.append(int(m.group(1)))
    return f"2.6.{max(nums)}" if nums else "unknown"

def post(body,state):
    marker="<!-- upstream-its-deep-watch state: "+" ".join(f"{k}={v}" for k,v in state.items())+" -->"
    run(["gh","issue","comment",str(ISSUE),"--repo",REPO,"--body",body+"\n\n"+marker],capture=False)

def diff_report(work,label,key,old_sha,new_sha,current):
    old=git_previous(work,old_sha)
    classification,summary,diff=analyze(old,current)
    report=[f"### {label} source analysis: {classification}",summary,
            f"- Previous: https://git.openldap.org/openldap/openldap/-/commit/{old_sha}",
            f"- Current: https://git.openldap.org/openldap/openldap/-/commit/{new_sha}",
            f"- Tracked symbols: {', '.join(TOKENS)}"]
    if diff:
        excerpt="\n".join(diff)[:18000]; tick=chr(96)
        fence=tick*max(3,max((len(m.group(0))+1 for m in re.finditer(r"`+",excerpt)),default=3))
        report.append(f"{fence}diff\n{excerpt}\n{fence}")
    if classification=="POTENTIAL_FIX_REVIEW_REQUIRED":
        report.append("**MANUAL REVIEW REQUIRED.** Heuristic candidate only, not a confirmed fix. Do not remove the carried patch before human review and stock-image regression.")
    return "\n\n".join(report)

def self_test():
    before="static int syncrepl_apply(void) {\nretry_diff:\n if ( retry ) { syncrepl_diff_entry(); }\n return 0;\n}\n"
    assert analyze(before,before)[0]=="NO_RELEVANT_CHANGE"
    assert analyze(before,before.replace("return 0;","return 1;"))[0]=="NO_RELEVANT_CHANGE"
    candidate=before.replace("if ( retry )","if ( retry ) { slap_mods_free(*modlist, 1); slap_entry2mods(entry, modlist, &text, buf, sizeof(buf)); }\n /* SLAP_ATTR_IXADD reset */\n if ( retry )")
    assert analyze(before,candidate)[0]=="POTENTIAL_FIX_REVIEW_REQUIRED"
    relevant=before.replace("syncrepl_diff_entry();","syncrepl_diff_entry(); /* dni.mods */")
    assert analyze(before,relevant)[0]=="RELEVANT_CHANGE_REVIEW_REQUIRED"
    print("PASS: deep upstream watcher self-tests")

def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--self-test",action="store_true"); args=ap.parse_args()
    if args.self_test: self_test(); return 0
    previous=last_state(); its=fetch_its()
    with tempfile.TemporaryDirectory(prefix="ldapium-its-watch-") as work:
        master,current=git_snapshot(work)
        rel26,rel26_current=git_branch_snapshot(work,"OPENLDAP_REL_ENG_2_6")
        release=latest_release(work)
        state={"master":master,"rel26":rel26,"release":release.replace(".","_"),
               "its":re.sub(r"[^A-Za-z0-9_.+-]","_",its["status"]+"-"+its["resolution"]),
               "milestone":re.sub(r"[^A-Za-z0-9_.+-]","_",its["milestone"]),
               "assignee":re.sub(r"[^A-Za-z0-9_.+-]","_",its["assignee"]),
               "updated":re.sub(r"[^A-Za-z0-9_.+-]","_",its["updated"]),"comments":its["comments"]}
        if not previous:
            post(f"OpenLDAP ITS#{ITS_ID} deep watcher initialized.\n\n- ITS: {its}\n- master: {master}\n- 2.6 branch: {rel26}\n- latest 2.6 release: {release}\n\nNo historical diff was available; future runs compare from this baseline. Automated analysis is heuristic and never authorizes patch removal.",state)
            return 0
        changes=[]
        for label,key,new_sha,current_source in (("master","master",master,current),("2.6 branch","rel26",rel26,rel26_current)):
            old_sha=previous.get(key)
            if old_sha!=new_sha:
                if not old_sha:
                    changes.append(f"### {label} baseline recorded\\n- Current: https://git.openldap.org/openldap/openldap/-/commit/{new_sha}")
                else:
                    try: changes.append(diff_report(work,label,key,old_sha,new_sha,current_source))
                    except Exception as exc: changes.append(f"{label} source diff unavailable: {type(exc).__name__}: {exc}")
        if previous.get("release")!=state["release"]:
            changes.append(f"### OpenLDAP 2.6 release detected\n- Previous: {previous.get('release')}\n- Current: {release}\nA release tag is not proof of a fix; stock validation requires an explicitly reviewed candidate.")
        if any(previous.get(k)!=state.get(k) for k in ("its","milestone","assignee","updated","comments")):
            changes.append("### ITS#10664 metadata changed\n"+"\n".join(f"- {k}: {previous.get(k,'unknown')} -> {v}" for k,v in its.items()))
        if changes:
            post(f"OpenLDAP ITS#{ITS_ID} deep upstream watch: changes detected.\n\n"+"\n\n".join(changes)+"\n\nAutomated analysis is heuristic. Human review is required; local retry_diff patch remains in place.",state)
        else: print("no change")
    return 0

if __name__=="__main__":
    try: raise SystemExit(main())
    except Exception as exc:
        print(f"upstream ITS deep watch failed: {exc}",file=sys.stderr); raise
