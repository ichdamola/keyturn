import json, sys, collections
d = json.load(open(sys.argv[1])); objs = d["objects"]
byid = {o["id"]: o for o in objs}
def alive(o): return not o.get("revoked") and not o.get("x_mitre_deprecated")
G = {}
def put(group, names):
    for n in names: G[n] = group
endpoint = ["Driver Load","Driver Metadata","File Access","File Creation","File Deletion","File Metadata","File Modification",
 "Firmware Modification","Drive Access","Drive Creation","Drive Modification","Kernel Module Load","Module Load","Named Pipe Metadata",
 "OS API Execution","Process Access","Process Creation","Process Metadata","Process Modification","Process Termination",
 "Scheduled Job Creation","Scheduled Job Metadata","Scheduled Job Modification","Service Creation","Service Metadata","Service Modification",
 "WMI Creation","Windows Registry Key Access","Windows Registry Key Creation","Windows Registry Key Deletion","Windows Registry Key Modification",
 "Host Status","Network Share Access","Network Connection Creation","Firewall Disable","Firewall Enumeration","Firewall Metadata","Firewall Rule Modification"]
put("endpoint", endpoint)
put("endpoint_content", ["Command Execution","Script Execution"])
put("network", ["Network Traffic Flow"])
put("network_content", ["Network Traffic Content"])
put("identity", ["Active Directory Credential Request","Active Directory Object Access","Active Directory Object Creation","Active Directory Object Deletion","Active Directory Object Modification",
 "Group Enumeration","Group Metadata","Group Modification","Logon Session Creation","Logon Session Metadata",
 "User Account Authentication","User Account Creation","User Account Deletion","User Account Metadata","User Account Modification","Web Credential Creation","Web Credential Usage"])
put("cloud_control", [n for n in ["Cloud Service Disable","Cloud Service Enumeration","Cloud Service Metadata","Cloud Service Modification","Cloud Storage Access","Cloud Storage Creation","Cloud Storage Deletion","Cloud Storage Enumeration","Cloud Storage Metadata","Cloud Storage Modification",
 "Image Creation","Image Deletion","Image Metadata","Image Modification","Instance Creation","Instance Deletion","Instance Enumeration","Instance Metadata","Instance Modification","Instance Start","Instance Stop",
 "Snapshot Creation","Snapshot Deletion","Snapshot Enumeration","Snapshot Metadata","Snapshot Modification","Volume Creation","Volume Deletion","Volume Enumeration","Volume Metadata","Volume Modification"]])
put("container", ["Container Creation","Container Enumeration","Container Start","Pod Creation","Pod Enumeration","Pod Modification"])
put("app_log", ["Application Log Content"])
put("external_intel", ["Active DNS","Passive DNS","Certificate Registration","Domain Registration","Malware Content","Malware Metadata","Response Content","Response Metadata","Social Media"])
comps = {o["id"]: o["name"] for o in objs if o["type"]=="x-mitre-data-component" and alive(o)}
unmapped = [n for n in comps.values() if n not in G]
assert not unmapped, unmapped
LOW_STRICT = {"endpoint_content","network_content","app_log"}
# technique -> components
tech_comps = collections.defaultdict(set)
for r in objs:
    if r["type"]=="relationship" and r.get("relationship_type")=="detects" and alive(r):
        ds = byid.get(r["source_ref"]); t = r["target_ref"]
        if not ds or not alive(ds): continue
        for aref in ds.get("x_mitre_analytic_refs", []):
            a = byid.get(aref)
            if not a: continue
            for ls in a.get("x_mitre_log_source_references", []):
                c = ls.get("x_mitre_data_component_ref")
                if c in comps: tech_comps[t].add(comps[c])
techs = [o for o in objs if o["type"]=="attack-pattern" and alive(o)]
pre = {"reconnaissance","resource-development"}
def tactics(o): return {p["phase_name"] for p in o.get("kill_chain_phases",[]) if p.get("kill_chain_name")=="mitre-attack"}
def groups_for(t, strict, ncc_network):
    gs=set()
    for n in tech_comps.get(t["id"],()):
        g=G[n]
        if ncc_network and n=="Network Connection Creation": g="network"
        if strict and g in LOW_STRICT: continue
        gs.add(g)
    return gs
def report(label, subset, strict, ncc_network):
    dist=collections.Counter()
    for t in subset:
        n=len(groups_for(t,strict,ncc_network)); dist[min(n,2)]+=1
    tot=len(subset)
    print(f"{label:58s} n={tot:4d}  0 groups {dist[0]/tot:6.1%}  1 group {dist[1]/tot:6.1%}  2+ groups {dist[2]/tot:6.1%}")
    return dist
post=[t for t in techs if not (tactics(t) <= pre)]
print("ATT&CK techniques incl. sub-techniques:", len(techs), " post-compromise:", len(post))
for strict in (False, True):
    for ncc in (False, True):
        lab=f"post-compromise | {'strict' if strict else 'lenient'} integrity | NCC->{'network' if ncc else 'endpoint'}"
        report(lab, post, strict, ncc)
print()
report("all techniques | strict | NCC->endpoint", techs, True, False)
print("\nPer tactic, post-compromise, strict integrity, NCC->endpoint:")
import itertools
alltac=collections.Counter(tc for t in post for tc in tactics(t))
for tac,_ in sorted(alltac.items()):
    if tac in pre: continue
    sub=[t for t in post if tac in tactics(t)]
    report("  "+tac, sub, True, False)
# group combos for 2+
combo=collections.Counter()
for t in post:
    gs=groups_for(t,True,False)
    if len(gs)>=2: combo[tuple(sorted(gs))]+=1
print("\nMost common group combinations (2+ groups, strict):")
for k,v in combo.most_common(8): print(" ",v,k)

# export per-technique groups for the scenario generator
out=[]
for t in post:
    ext=[r["external_id"] for r in t.get("external_references",[]) if r.get("source_name")=="mitre-attack"]
    out.append({"technique_id": ext[0] if ext else t["id"], "name": t["name"],
                "tactics": sorted(tactics(t)),
                "groups_strict": sorted(groups_for(t,True,False)),
                "groups_lenient": sorted(groups_for(t,False,False))})
out.sort(key=lambda x:x["technique_id"])
json.dump({"attack_version": "20.2", "note": "Groups are the write path groups of ATT&CK data components referenced by each technique's detection strategies. Strict integrity excludes Command Execution, Script Execution, Network Traffic Content and Application Log Content. Upper bound: could detect, not does detect.", "techniques": out}, open(sys.argv[2],"w"), indent=1)
print("wrote", len(out))
