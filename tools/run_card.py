#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Write a run card (RUN.md, index.html, cbom.json) for one Aegis-PQC run folder.

The card is a six-part summary for a maintainer or security lead, built only from the run's own
signed artifacts:
  1. agent provenance and guardrails   2. risk and hybrid design (before -> after)
  3. mutation gate proof               4. signed bundle, signer fingerprint and verify command
  5. CycloneDX CBOM (diff when an after-inventory exists)   6. human review sign-off

Inputs found in the run folder: a full run record (aegis-run.json or attestation-*.json holding
"bundle"), or a bare bundle (attestation-bundle.json) plus inventory.json and migration-plan.json.
inventory-after.json, if present, gives the CBOM diff.

Nothing is claimed that the artifacts do not show. Section 6 reads "pending" unless --reviewed is
passed: pass it only after a person has actually reviewed the run.

Usage:
  python tools/run_card.py RUN_DIR --company NAME [--reviewer NAME --reviewed]
         [--repo URL@SHA] [--fingerprint-url URL] [--verifier-ref COMMIT] [--date YYYY-MM-DD]
"""
import argparse
import datetime
import glob
import html
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

BANNER = ("Shared privately with {}. Not published. Happy to take it down or hold it until you’ve "
          "addressed anything here.")

# What each mutation operator injects and what killing it proves (aegis/remediate/mutants.py, mutants_ts.py).
MUTANTS = {
    "strip-pqc-verify": "removes the ML-DSA verify call (or makes it True): a downgrade to classical-only verification is caught",
    "drop-pqc-sign": "signs with an empty ML-DSA half: a hybrid signature missing its post-quantum part is caught",
    "drop-pqc-from-combiner": "drops the ML-KEM secret from the key combiner: a classical-only session key is caught",
    "accept-all": "makes a verify function return True unconditionally: verification fails closed",
    "skip-length-check": "disables a length guard: malformed or truncated signatures are rejected",
    "slice-off-by-one": "shifts where the classical and post-quantum halves are split: both halves are parsed and checked",
    "weaken-combiner": "turns `classical and pqc` into `classical or pqc`: one valid half alone is not accepted",
    "const-rng": "replaces an entropy call with zero bytes: predictable key or nonce material is caught",
    "pin-mode": "pins the rollout mode: the tests tell every rollout mode apart at each site",
}

# Wire sizes at NIST level 3 (FIPS 203/204). Hybrid signature = 16 B header (AEGIS-HYBRID-2 + u16 length)
# + classical signature + 3,309 B ML-DSA-65 signature.
_MLDSA65_SIG, _MLDSA65_PK, _HDR, _MLKEM768_CT, _MLKEM768_PK = 3309, 1952, 16, 1088, 1184
HYBRID = {
    "Ed25519": ("Ed25519 + ML-DSA-65 (FIPS 204)", "TNFL",
                f"signature 64 B → {64 + _HDR + _MLDSA65_SIG:,} B; each signer also publishes a {_MLDSA65_PK:,} B ML-DSA-65 public key"),
    "RSA": ("RSA + ML-DSA-65 (FIPS 204)", "TNFL",
            f"RSA-2048 signature 256 B → {256 + _HDR + _MLDSA65_SIG:,} B; each signer also publishes a {_MLDSA65_PK:,} B ML-DSA-65 public key"),
    "ECDSA": ("ECDSA + ML-DSA-65 (FIPS 204)", "TNFL",
              f"P-256 DER signature up to 72 B → up to {72 + _HDR + _MLDSA65_SIG:,} B; each signer also publishes a {_MLDSA65_PK:,} B ML-DSA-65 public key"),
    "X25519": ("X25519 + ML-KEM-768 (FIPS 203), X-Wing-ordered SHA3-256 combiner", "HNDL",
               "key share 32 B → 1,138 B (18 B header + 32 B X25519 + 1,088 B ML-KEM-768 ciphertext)"),
}
HYBRID_WHY = {
    "TNFL": "Both halves must verify, so a forger has to break the classical scheme and ML-DSA. If ML-DSA were "
            "broken tomorrow, the classical half still holds.",
    "HNDL": "The session key is derived from both shared secrets, so recorded traffic stays private unless both "
            "the classical exchange and ML-KEM are broken. If ML-KEM were broken tomorrow, the classical half still holds.",
}
# What Aegis patches on its own today (aegis/remediate/workitems.py POLICIES); everything else is plan only.
AUTOMATED = {
    "Ed25519": "Ed25519 via pyca/cryptography (Python), crypto/ed25519 (Go) and ed25519-dalek (Rust)",
    "X25519": "X25519 via pyca/cryptography (Python)",
    "RSA": "RSA signatures via pyca/cryptography (Python)",
    "ECDSA": "ECDSA signatures via pyca/cryptography (Python)",
}
AUTOMATION_HOLDS = ("RSA encryption, ECDH, secp256k1, prehashed signing, other libraries and externally fixed "
                    "formats (JWT, COSE, X.509, WebAuthn) are held for a person before any model is called")
AXES = {"HNDL": "harvest-now-decrypt-later: traffic recorded today can be decrypted once a quantum computer exists",
        "TNFL": "trust-now-forge-later: signatures that must stay valid past ~2035 can then be forged"}


def _load(p):
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def load_run(run_dir):
    """Return (record, bundle, inventory, plan, inventory_after, bundle_file)."""
    record, bundle_file = None, None
    for p in sorted(glob.glob(os.path.join(run_dir, "aegis-run.json")) + glob.glob(os.path.join(run_dir, "attestation*.json"))):
        d = _load(p)
        if isinstance(d, dict) and isinstance(d.get("bundle"), dict):
            record, bundle_file = d, os.path.basename(p)
            break
        if isinstance(d, dict) and "merkle_root" in d and bundle_file is None:
            record, bundle_file = {"bundle": d}, os.path.basename(p)
    if record is None:
        raise SystemExit(f"{run_dir}: no run record or attestation bundle found")
    opt = lambda name: _load(os.path.join(run_dir, name)) if os.path.exists(os.path.join(run_dir, name)) else None
    inventory = record.get("inventory") or opt("inventory.json")
    plan = record.get("plan") or opt("migration-plan.json")
    return record, record["bundle"], inventory, plan, opt("inventory-after.json"), bundle_file


def _family(alg):
    for k in ("Ed25519", "RSA", "X25519"):
        if k.lower() in alg.lower():
            return k
    return "ECDSA" if "ecdsa" in alg.lower() or alg.startswith("ECD") else None


def _cbom_counts(inv):
    from aegis.cbom import build_cbom, locations
    cbom = build_cbom(inv)
    return cbom, {c["name"]: len(locations(c)) for c in cbom["components"]}


def _repo_from_report(run_dir):
    p = os.path.join(run_dir, "REPORT.md")
    if os.path.exists(p):
        m = re.search(r"Repo: `([^`]+)`", open(p, encoding="utf-8").read())
        if m:
            return m.group(1)
    return None


def build(run_dir, company, reviewer=None, reviewed=False, repo=None, fingerprint_url=None,
          verifier_ref="main", date=None, notes=(), kex=(), plan_only=None, sig_only=(), targets=None):
    targets = targets or {}
    record, bundle, inv, plan, inv_after, bundle_file = load_run(run_dir)
    date = date or datetime.date.today().isoformat()
    sig = bundle.get("signature") or {}
    fp = sig.get("key_id") or "(unsigned)"
    gate = bundle.get("mutation_gate")
    inference = record.get("inference") or []
    is_ship = bundle.get("verdict") == "SHIP"
    subject = bundle.get("subject") or {}
    repo = repo or (subject.get("repo") and f"{subject['repo']} @ {(subject.get('base') or {}).get('git_commit', '')[:7]}".rstrip(" @")) \
        or _repo_from_report(run_dir) or "(repository not recorded)"
    version = bundle.get("tool_version", "?")
    L = []
    w = L.append
    w(f"> {BANNER.format(company)}\n")
    title = "Hybrid post-quantum migration" if gate else "Post-quantum readiness scan"
    w(f"# {title}: `{repo}`\n")
    w(f"Run date {date} · Aegis-PQC v{version} · verdict **{bundle.get('verdict', '?')}**\n")

    # 1. Provenance and guardrails
    w("## 1. Agent provenance and guardrails\n")
    if not gate:
        w(f"- **Pipeline:** a deterministic scan by [Aegis-PQC](https://github.com/exocognosis/aegis-pqc) v{version}. "
          "No model was used and no code was changed: this run is an inventory and a migration plan.")
        w("- **Guardrails for the next step:** when Aegis migrates code, a model proposes the patch, and deterministic, "
          "sandboxed checks decide. The guarded applier rejects any edit to existing tests or CI workflows. Secrets are "
          "redacted before inference. Tests run in a `--network none` container against hash-locked dependencies. "
          "Every security mutant must be killed before anything ships.\n")
    else:
        rules = sorted({i["provider"][5:] for i in inference if str(i.get("provider", "")).startswith("rule:")})
        models = sorted({f"{i.get('model_answered') or i.get('model_requested')} via {i.get('provider')}"
                         for i in inference if not str(i.get("provider", "")).startswith("rule:")})
        red = sum(int(i.get("redactions") or 0) for i in inference)
        source = (f"deterministic rule template {', '.join(f'`{r}`' for r in rules)}" if rules and not models else
                  f"model {', '.join(models)}" + (f", after rule template {', '.join(rules)}" if rules else ""))
        deps = record.get("dependencies") or {}
        w(f"- **Pipeline:** the patch was proposed by {source}, through [Aegis-PQC](https://github.com/exocognosis/aegis-pqc) "
          f"v{version}. Deterministic, sandboxed checks decided whether it ships, not the model.")
        w(f"- **Guardrails:** the guarded applier rejects any edit to existing tests or CI workflows. {red} secret(s) were "
          f"redacted before inference. Tests ran in a `--network none` container against "
          f"{'hash-locked' if deps.get('mode') == 'locked-hashes' else 'pinned'} dependencies"
          + (f" (resolved set SHA3-256 `{deps['resolved_sha3'][:16]}…`)" if deps.get("resolved_sha3") else "") + ".")
        w(f"- **Inference records:** {len(inference)} ({', '.join(sorted({i.get('op', '?') for i in inference}))}); "
          "each prompt and response hash is in the signed Merkle tree.\n")

    # 2. Risk and hybrid design
    w("## 2. Risk and hybrid design (before → after)\n")
    if inv:
        total = (inv["confirmed_count"] + inv["needs_review_count"] if "confirmed_count" in inv and "needs_review_count" in inv
                 else len(inv.get("findings") or []) or inv.get("finding_count", 0))
        conf = inv.get("confirmed_count")
        w(f"Findings: **{total}** in {inv.get('files_scanned', '?')} files"
          + (f" ({conf} confirmed at confidence \u2265 {inv.get('confidence_threshold', 0.8)})" if conf is not None else "") + ". "
          f"Exposures in confirmed non-test code: HNDL **{inv.get('hndl_exposures', 0)}**, TNFL **{inv.get('tnfl_exposures', 0)}**."
          + (" These counts follow the scanner's classification; see the reviewer correction below." if kex or sig_only or targets else "") + "\n")
    axes = set()
    rows = []
    fams, manual, corrected, sig_fixed, retargeted = [], [], [], [], []
    hybrid_axes = set()  # axes that still have a row using an Aegis hybrid design
    for st in (plan or {}).get("steps", []):
        fam = _family(st.get("algorithm", ""))
        design, axis, size = HYBRID.get(fam, (st.get("replacement", "?"), "/".join(st.get("risk_axes", [])), "see plan"))
        hndl = any(x.startswith("HNDL") for x in st.get("risk_axes") or [])
        risk = "/".join(st.get("risk_axes", [])) or axis
        # The scanner itself marks Ed25519/ECDSA-curve code that only does ECDH as key agreement (HNDL, no TNFL).
        scanner_kex = fam in ("Ed25519", "ECDSA") and hndl and not any(
            x.startswith("TNFL") for x in st.get("risk_axes") or [])
        if fam in kex or scanner_kex:  # this code uses the curve only for key agreement, never to sign
            design = "hybrid with ML-KEM-768 (FIPS 203): both shared secrets feed the key derivation"
            size = (f"each message adds a {_MLKEM768_CT:,} B ML-KEM-768 ciphertext; each recipient publishes a "
                    f"{_MLKEM768_PK:,} B ML-KEM-768 public key")
            if fam in kex:  # reviewer correction over the signed plan
                corrected.append(st.get("algorithm", "?"))
                risk = f"HNDL (reviewer; signed plan: {risk})"
                st = dict(st, risk_axes=["HNDL"])
        elif fam in sig_only:  # reviewer: signatures only here, no key agreement
            sig_fixed.append(st.get("algorithm", "?"))
            risk = f"TNFL (reviewer; signed plan: {risk})"
            st = dict(st, risk_axes=["TNFL"])
        elif fam in ("ECDSA", "RSA") and hndl:  # the key-establishment half (ECDH, RSA encryption) moves to ML-KEM
            kx = "ECDH" if fam == "ECDSA" else "RSA encryption"
            design = f"signatures: {design}; {kx}: hybrid with ML-KEM-768 (FIPS 203)"
            size = f"{size}; key establishment adds a {_MLKEM768_CT:,} B ML-KEM-768 ciphertext"
        if fam in targets:  # reviewer: the right target here is not an Aegis hybrid
            retargeted.append(st.get("algorithm", "?"))
            design, size = targets[fam]
        else:
            hybrid_axes.update(x.split("-")[0] for x in (st.get("risk_axes") or [axis]))
        if fam in AUTOMATED and not plan_only and not (fam in kex or scanner_kex):  # Aegis holds ECDH for a person
            fams.append(fam)
        else:
            manual.append(st.get("algorithm", "?"))
        axes.update(st.get("risk_axes") or [axis])
        rows.append(f"| {st.get('priority', '')} | {st.get('algorithm')} | {st.get('sites', '')} | "
                    f"{risk} | {design} | {size} |")
    if rows:
        w(f"| Priority | Before | Matching lines | Risk | {'After' if retargeted else 'After (hybrid)'} | Wire size |\n|---|---|---|---|---|---|")
        L.extend(rows)
        w("")
        tlsx = any("TLS" in m or "X.509" in m for m in manual)
        w("Counts are source lines the scanner matched outside test code, not distinct call sites: one call can span "
          "several lines" + (", and TLS and X.509 counts include lines that only pass a configuration or certificate "
                             "along" if tlsx else "") + ".\n")
        auto = [AUTOMATED[f] for f in dict.fromkeys(fams)]
        if auto:
            w(f"- **What Aegis migrates automatically today:** {'; '.join(auto)}."
              + (f" Within those, {AUTOMATION_HOLDS}." if set(fams) & {"RSA", "ECDSA"} else ""))
        if corrected:
            w(f"- **Reviewer correction:** the signed plan treats {' and '.join(corrected)} as signatures. In this code "
              "they are used only for key agreement (ECDH), so this page shows them as HNDL with an ML-KEM-768 hybrid. "
              "The signed bundle is unchanged and still records the scanner's classification.")
        if sig_fixed:
            w(f"- **Reviewer correction:** the signed plan treats {' and '.join(sig_fixed)} as key agreement as well as "
              "signatures. This code has no key agreement on it, so this page shows it as TNFL only. The signed bundle "
              "is unchanged.")
        if retargeted:
            w(f"- **Reviewer correction:** the After column for {' and '.join(retargeted)} replaces the signed plan's "
              "hybrid design; see the notes below. The signed bundle is unchanged.")
        if plan_only:
            w(f"- **Plan only (a person migrates these):** every row. {plan_only}")
        elif manual:
            w(f"- **Plan only (a person migrates these):** {', '.join(manual)}."
              + (" TLS server configuration files (nginx, Envoy, HAProxy) can be rewritten with `aegis tls-config`."
                 if any("TLS" in m for m in manual) else ""))
    ro = bundle.get("rollout") or {}
    helper_v = str((ro.get("helper") or {}).get("version", ""))
    # Aegis >= helper v2 / AEGIS-HYBRID-2: both halves sign a domain-separated message (a stripped half is not a valid
    # classical signature). A scan plans with the current templates; a migration run says so only when its helper does.
    domain = (not gate) or (helper_v.isdigit() and int(helper_v) >= 2)
    for a in sorted(axes):
        k = a.split("-")[0]
        if k in AXES:
            extra = (" Both halves sign a domain-separated message, so a half stripped from a hybrid is not a valid "
                     "classical signature." if k == "TNFL" and domain else "")
            w(f"- **{a}:** {AXES[k]}." + (f" {HYBRID_WHY[k]}{extra}" if k in hybrid_axes else ""))
    if gate:
        w(f"- **Public API:** the existing tests ran unmodified and passed, so the API they exercise is unchanged. Rollout: "
          f"{ro.get('strategy', 'cutover')}" + (f", default mode `{ro.get('default')}` (wire behaviour unchanged until "
          f"signers move to `sign-hybrid`)" if ro.get("strategy") == "staged" else "") + ".")
    elif fams:
        w("- **Public API:** for the rows Aegis migrates automatically, the migration keeps public function "
          "signatures; a staged rollout starts in `accept-both`, which changes nothing on the wire until signers "
          "move to `sign-hybrid`.")
    for n in notes or ():
        w(f"- **Note:** {n}")
    w("")

    # 3. Mutation gate
    w("## 3. Mutation gate\n")
    bf = bundle.get("baseline_failures") or {}
    nbf = bf.get("count", len(bf.get("tests", []))) if isinstance(bf, dict) else len(bf) if isinstance(bf, list) else 0
    baseline = ("The existing tests ran unmodified and passed before and after the patch." if not nbf else
                f"The existing tests ran unmodified; {nbf} already failed before the patch and were tolerated (signed in the bundle).")
    if not gate:
        w("Not run: a scan executes no migration. A migration run must kill every injected security mutant "
          "before it can ship.\n")
    else:
        w(f"**{'PASSED' if gate.get('passed') else 'FAILED'} {gate.get('killed')}/{gate.get('total_mutants')}** "
          f"(required kill rate {gate.get('required_kill_rate', 1.0):.0%}). " + baseline)
        if gate.get("new_tests"):
            w("New tests: " + ", ".join(f"`{t}`" for t in gate["new_tests"]) + "\n")
        w("```")
        killed_all = gate.get("killed") == gate.get("total_mutants")
        for op, n in sorted((gate.get("operators") or {}).items()):
            w(f"{op}: {n} injected, {'all KILLED' if killed_all else 'see bundle'}")
        w("```")
        for op in sorted(gate.get("operators") or {}):
            w(f"- `{op}` {MUTANTS.get(op, '')}")
        if gate.get("equivalent_mutants"):
            w(f"- Equivalent mutants (reviewed, excluded): {len(gate['equivalent_mutants'])}")
        w("")

    # 4. Bundle
    w("## 4. Signed attestation bundle\n")
    w(f"- **Bundle:** [`{bundle_file}`]({bundle_file}), format {bundle.get('bundle_version')}, signed with "
      f"{sig.get('algorithm', 'ML-DSA-65 (FIPS 204)')}.")
    w(f"- **Commits to:** an {bundle.get('merkle_tree', 'RFC6962-SHA3-256')} Merkle tree of {bundle.get('leaf_count')} leaves "
      f"(root `{bundle.get('merkle_root')}`): the scan findings (inventory hash `{str(bundle.get('inventory_hash'))[:16]}…`), "
      f"the plan steps (plan hash `{str(bundle.get('plan_hash'))[:16]}…`)"
      + (", every inference record, the mutation gate and the resolved dependency set" if gate else "") + ".")
    w(f"- **Signer fingerprint:** `{fp}`" + (f" (published at {fingerprint_url})" if fingerprint_url else
                                              " (**not yet published anywhere independent of this page**)") + ".")
    vurl = f"https://raw.githubusercontent.com/exocognosis/aegis-pqc/{verifier_ref}/tools/aegis-verify.py"
    w(f"- **Verify locally** (single file, needs only `pip install pqcrypto`):\n")
    w("```bash")
    w(f"curl -sO {vurl}")
    w(f"python aegis-verify.py bundle {bundle_file} --trust {fp}" + ("" if is_ship else " --any-verdict")
      + (f" --max-baseline-failures {nbf}" if nbf else ""))
    w("```")
    if not is_ship:
        w("`--any-verdict` is needed because a scan has no SHIP verdict; it still checks the signature and every hash.\n")
    else:
        w("")

    # 5. CBOM
    w("## 5. CycloneDX CBOM\n")
    if inv:
        cbom, before = _cbom_counts(inv)
        with open(os.path.join(run_dir, "cbom.json"), "w", encoding="utf-8") as f:
            json.dump(cbom, f, indent=1)
        after = _cbom_counts(inv_after)[1] if inv_after else None
        w("Confirmed, non-test assets ([`cbom.json`](cbom.json), CycloneDX 1.6):\n")
        w("| Asset | Locations before | " + ("Locations after |" if after is not None else "Planned target |"))
        w("|---|---|---|")
        for c in cbom["components"]:
            name = c["name"]
            tail = after.get(name, 0) if after is not None else next(p["value"] for p in c["properties"] if p["name"] == "aegis:transition-target")
            if after is None and _family(name) in targets:
                tail = f"{targets[_family(name)][0]} (reviewer correction; cbom.json keeps the scanner's target)"
            elif after is None and _family(name) in kex:
                tail = "Hybrid with ML-KEM-768 (reviewer correction; cbom.json keeps the scanner's target)"
            w(f"| {name} (quantum-vulnerable) | {before[name]} | {tail} |")
        w("")
    else:
        w("No inventory in this run folder.\n")

    # 6. Sign-off
    w("## 6. Human review\n")
    if reviewed and reviewer:
        what = "the diff, the key-combiner logic and the test assertions" if gate else "the findings, the triage and the plan"
        w(f"Reviewed by **{reviewer}** on {date}: I personally checked {what} before sharing this.\n")
    else:
        w("**Pending:** not yet reviewed by a person. Do not share this page until it is.\n")

    md = "\n".join(L) + "\n"
    with open(os.path.join(run_dir, "RUN.md"), "w", encoding="utf-8") as f:
        f.write(md)
    files = sorted(x for x in os.listdir(run_dir) if x not in ("index.html",) and not x.startswith("."))
    page = render_html(md, f"Aegis-PQC: {repo}", files)
    with open(os.path.join(run_dir, "index.html"), "w", encoding="utf-8") as f:
        f.write(page)
    return md


def _inline(s):
    s = html.escape(s, quote=False)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    return re.sub(r"\[([^\]]+)\]\(([^)]+)\)", lambda m: f'<a href="{m.group(2)}">{m.group(1)}</a>', s)


def render_html(md, title, files):
    out, in_code, in_list, table = [], False, False, []

    def flush():
        nonlocal in_list, table
        if in_list:
            out.append("</ul>"); in_list = False
        if table:
            head, *body = [r for r in table if not re.match(r"^\|[-| ]+\|$", r)]
            cells = lambda r: [c.strip() for c in r.strip("|").split("|")]
            out.append("<table><tr>" + "".join(f"<th>{_inline(c)}</th>" for c in cells(head)) + "</tr>"
                       + "".join("<tr>" + "".join(f"<td>{_inline(c)}</td>" for c in cells(r)) + "</tr>" for r in body)
                       + "</table>")
            table = []
    for line in md.splitlines():
        if line.startswith("```"):
            flush()
            out.append("</code></pre>" if in_code else "<pre><code>")
            in_code = not in_code
            continue
        if in_code:
            out.append(html.escape(line)); continue
        if line.startswith("|"):
            table.append(line); continue
        if not line.startswith("- "):
            flush()
        if line.startswith("> "):
            out.append(f'<p class="banner"><strong>{_inline(line[2:])}</strong></p>')
        elif line.startswith("## "):
            out.append(f"<h2>{_inline(line[3:])}</h2>")
        elif line.startswith("# "):
            out.append(f"<h1>{_inline(line[2:])}</h1>")
        elif line.startswith("- "):
            if not in_list:
                out.append("<ul>"); in_list = True
            out.append(f"<li>{_inline(line[2:])}</li>")
        elif line.strip():
            out.append(f"<p>{_inline(line)}</p>")
    flush()
    links = "".join(f'<li><a href="{html.escape(f)}">{html.escape(f)}</a></li>' for f in files)
    style = ("body{font:15px/1.5 system-ui,sans-serif;max-width:900px;margin:2em auto;padding:0 1em;color:#111}"
             "code,pre{font:13px ui-monospace,monospace;background:#f4f4f4}pre{padding:.8em;overflow:auto}"
             "table{border-collapse:collapse;margin:.5em 0}td,th{border:1px solid #ccc;padding:.3em .6em;text-align:left}"
             ".banner{background:#fff6d6;border:1px solid #e6cf7a;padding:.6em .8em}")
    return ("<!doctype html><meta charset=utf-8><meta name=robots content=\"noindex, nofollow\">"
            f"<meta name=viewport content=\"width=device-width,initial-scale=1\"><title>{html.escape(title)}</title>"
            f"<style>{style}</style>\n" + "\n".join(out) + f"\n<h2>Files</h2><ul>{links}</ul>\n")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("run_dir")
    ap.add_argument("--company", required=True, help="who the page is shared with (banner line)")
    ap.add_argument("--reviewer", help="name for the human sign-off")
    ap.add_argument("--reviewed", action="store_true", help="the reviewer has actually reviewed this run")
    ap.add_argument("--repo", help="repository and commit, when the run record does not carry them")
    ap.add_argument("--fingerprint-url", help="where the signer fingerprint is published independently")
    ap.add_argument("--verifier-ref", default="main", help="aegis-pqc commit to pin the verifier download to")
    ap.add_argument("--date", help="run date (default: today)")
    ap.add_argument("--kex", action="append", default=[], choices=sorted(AUTOMATED),
                    help="reviewer correction: this family is used only for key agreement here (repeatable)")
    ap.add_argument("--sig", action="append", default=[], choices=sorted(AUTOMATED),
                    help="reviewer correction: this family is used only for signatures here (repeatable)")
    ap.add_argument("--target", action="append", default=[], metavar="FAMILY=AFTER|SIZE",
                    help="reviewer correction: replace a row's After and Wire size columns (repeatable)")
    ap.add_argument("--plan-only", metavar="REASON", help="reviewer: no row is migrated automatically, and why")
    ap.add_argument("--note", action="append", default=[], help="a target-specific caveat for section 2 (repeatable)")
    a = ap.parse_args(argv)
    if a.reviewed and not a.reviewer:
        ap.error("--reviewed needs --reviewer")
    build(a.run_dir, a.company, a.reviewer, a.reviewed, a.repo, a.fingerprint_url, a.verifier_ref, a.date, a.note, tuple(a.kex), a.plan_only, tuple(a.sig),
          {f: tuple((v.split("|", 1) + ["see notes"])[:2]) for f, v in (t.split("=", 1) for t in a.target)})
    print(os.path.join(a.run_dir, "RUN.md"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
