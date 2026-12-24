"""Client dashboard: what the end user sees when the swarm deploys.
One self-contained HTML page built from the scan, the CBOM, the plan, and
recorded migration progress. Structure follows the PQC Topology model:
risk is split sunk vs remediable per axis, and the transition order is
ranked by window logic, not by finding count."""
import os, json, datetime, html as H
from .planner import risk_rank
from .standards import coverage_line
from .unscanned import warnings
def _progress(root, steps):
    """Progress from recorded migrations: <root>/.aegis/progress.json
    {"completed_algorithms": [...]} written by migration runs."""
    done=set()
    p=os.path.join(root,".aegis","progress.json")
    if os.path.exists(p):
        try: done=set(json.load(open(p)).get("completed_algorithms",[]))
        except Exception: pass
    rep=os.path.join(root,"reports")
    if os.path.isdir(rep):
        for dirpath,_dirs,files in os.walk(rep):
            if "aegis-run.json" in files:
                try:
                    run=json.load(open(os.path.join(dirpath,"aegis-run.json")))
                    if str(run.get("bundle",{}).get("verdict","")).startswith("SHIP"):
                        for f in run.get("inventory",{}).get("findings",[]): done.add(f["algorithm"])
                except Exception: pass
        for d in os.listdir(rep):
            b=os.path.join(rep,d,"attestation-bundle.json")
            if os.path.exists(b):
                try:
                    bj=json.load(open(b))
                    if str(bj.get("verdict","")).startswith("SHIP"):
                        for f in bj.get("inventory",{}).get("findings",[]): done.add(f["algorithm"])
                except Exception: pass
    return done
def _rank(step):
    axes=step.get("risk_axes",[])
    if "TNFL-long-lived" in axes: return (0,"Window closes permanently at CRQC: re-anchor first, while the classical signature still proves the original.")
    if "HNDL" in axes: return (1,"Recorded traffic is exposed from today: every day classical adds sunk risk that migration cannot recover.")
    if "TNFL" in axes: return (2,"Forgeable after CRQC for any verifier still accepting the classical scheme.")
    return (3,"Defense in depth: below the IR 8547 deprecation horizon but not on a quantum axis.")
def _fleet_section(fs):
    """Small table from `aegis fleet status --json` (violations first)."""
    e=H.escape
    rows="".join(f'<tr><td><b>{e(str(v["service"]))}</b></td><td colspan="4" style="color:#f85149">VIOLATION: {e(str(v["reason"]))}</td></tr>'
                 for v in fs.get("violations", []))
    for s in fs.get("services", []):
        blocked="<br>".join(e(r) for r in s.get("blocked_by", []))
        hold="<br>".join(e(r) for r in (s.get("hold") or []))
        rows+=(f'<tr><td><b>{e(str(s["id"]))}</b></td><td>{e(str(s["mode"]))}{" (manual)" if s.get("manual") else ""}</td>'
               f'<td>{e(str(s.get("code_pr") or "none"))}</td><td>{hold}</td><td>{blocked}</td></tr>')
    return (f'<h2>Fleet rollout - {e(str(fs.get("fleet", "")))}</h2><table><tr><th>Service</th><th>Mode</th><th>Code PR</th>'
            f'<th>Hold</th><th>Blocked by</th></tr>{rows}</table>')


def build_dashboard(inventory, plan_steps, cbom, root, name, fleet_status=None):
    from .cbom import locations, summary
    totals=summary(cbom)
    inv=inventory; done=_progress(root, plan_steps)
    total_steps=len(plan_steps); done_steps=sum(1 for s in plan_steps if s["algorithm"] in done)
    pct=int(100*done_steps/total_steps) if total_steps else 0
    ranked=sorted(plan_steps, key=lambda s:(risk_rank(s.get("risk_axes",[])), -s["sites"]))
    def card(label, val, sub=""):
        return f'<div class="card"><div class="num">{val}</div><div class="lab">{label}</div><div class="sub">{sub}</div></div>'
    rows=""
    for c in cbom["components"]:
        props={p["name"]:p["value"] for p in c["properties"]}
        sites=locations(c); locs="<br>".join(H.escape(l) for l in sites[:6]) + ("<br>..." if len(sites)>6 else "")
        status = "Migrated" if c["name"] in done else "Classical - migration required"
        rows+=f'<tr><td><b>{H.escape(c["name"])}</b><br><span class="mut">{H.escape(props["aegis:risk-axes"])}</span></td><td>{H.escape(props["aegis:transition-target"])}</td><td>{H.escape(props["aegis:standard"])}</td><td class="loc">{locs}</td><td>{status}</td></tr>'
    order=""
    for i,s in enumerate(ranked,1):
        r,why=_rank(s)
        st="Done" if s["algorithm"] in done else s["priority"]
        order+=f'<tr><td class="rk">{i}</td><td><b>{H.escape(s["algorithm"])}</b> x{s["sites"]}<br><span class="mut">{H.escape(why)}</span></td><td>{H.escape(s["replacement"])}</td><td>{st}</td></tr>'
    bars=""
    for s in ranked:
        d = 100 if s["algorithm"] in done else 0
        bars+=f'<div class="bar-row"><span>{H.escape(s["algorithm"])}</span><div class="bar"><div style="width:{d}%"></div></div><span>{d}%</span></div>'
    fleet_html=_fleet_section(fleet_status) if fleet_status else ""
    unread="".join(f'<div class="panel"><b>{H.escape(h)}</b> {H.escape(r)}</div>' for h,r in warnings(inv))
    ts=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>Aegis-PQC Client Dashboard - {H.escape(name)}</title>
<style>body{{font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#0d1117;color:#e6edf3;margin:0;padding:28px}}
h1{{font-size:22px;margin:0 0 4px}} h2{{font-size:16px;margin:26px 0 8px;color:#7ee787}}
.mut{{color:#8b949e;font-size:12px}} .cards{{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0}}
.card{{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:14px 18px;min-width:130px}}
.num{{font-size:28px;font-weight:700}} .lab{{font-weight:600}} .sub{{color:#8b949e;font-size:12px}}
table{{width:100%;border-collapse:collapse;background:#161b22;border:1px solid #30363d;border-radius:10px;overflow:hidden}}
td,th{{padding:9px 11px;border-bottom:1px solid #21262d;font-size:13px;vertical-align:top;text-align:left}}
.loc{{font-family:monospace;font-size:11px;color:#8b949e}} .rk{{font-size:18px;font-weight:700;color:#7ee787}}
.bar-row{{display:flex;align-items:center;gap:10px;margin:5px 0;font-size:13px}} .bar-row span:first-child{{width:170px}}
.bar{{flex:1;background:#21262d;border-radius:6px;height:12px}} .bar div{{background:#238636;height:12px;border-radius:6px}}
.panel{{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:14px 18px;margin:10px 0;font-size:14px;line-height:1.55}}
.big{{font-size:34px;font-weight:700;color:#7ee787}}</style></head><body>
<h1>Aegis-PQC Migration Dashboard</h1>
<div class="mut">{H.escape(name)} | Generated {ts} | {H.escape(coverage_line())}</div>
<div class="cards">
{card("Crypto assets (CBOM)", totals['assets'], f"{totals['locations']} locations")}
{card("HNDL exposures", inv['hndl_exposures'], "harvest now, decrypt later")}
{card("TNFL exposures", inv.get('tnfl_exposures',0), f"{inv.get('tnfl_long_lived',0)} long-lived")}
{card("P0 items", sum(1 for s in plan_steps if s['priority'].startswith('P0')), "act before the 2030 deprecation")}
{card("Migration progress", f"{pct}%", f"{done_steps} of {total_steps} plan steps complete")}
</div>
{unread}
{fleet_html}
<h2>Sunk vs remediable risk (PQC Topology model)</h2>
<div class="panel"><b>HNDL:</b> traffic already recorded under classical key exchange is <b>sunk</b>: migration cannot recover it, and the sunk share grows every day the estate stays classical. What remains <b>remediable</b> is all future traffic, which is why key exchange ranks near the top.<br>
<b>TNFL:</b> long-lived signed evidence is <b>remediable today and sunk forever after CRQC</b>: countersign it now (FIPS 204 + FIPS 205 anchor) and provenance survives; wait, and no one can ever again distinguish the original from a forgery. That closing window is why re-anchoring ranks first.</div>
<h2>Transition order</h2>
<table><tr><th>#</th><th>Asset and why it ranks here</th><th>Changes to</th><th>Status</th></tr>{order}</table>
<h2>Cryptographic bill of materials</h2>
<table><tr><th>Asset</th><th>Changes to</th><th>Standard</th><th>Locations</th><th>Status</th></tr>{rows}</table>
<h2>Progress toward the goal</h2>
<div class="panel"><span class="big">{pct}%</span> of the migration plan is complete. Full PQC posture means every asset below at its target standard, every long-lived record re-anchored, and the attestation bundle verifying clean.</div>
{bars}
<div class="mut" style="margin-top:18px">Generated by Aegis-PQC. Prioritization model: PQC Topology (HNDL/TNFL, sunk vs remediable). Standards: NIST FIPS 203, 204, 205; deprecation horizon NIST IR 8547.</div>
</body></html>"""
