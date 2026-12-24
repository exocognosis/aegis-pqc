#!/usr/bin/env python3
"""OSS PQC readiness benchmark: scan pinned public repositories and publish what the scanner reports.

    python tools/oss_benchmark.py                       # clone, scan and write all outputs
    python tools/oss_benchmark.py --only psf/requests   # some targets (repeatable), merged into the results
    python tools/oss_benchmark.py --render              # rewrite the Markdown from the committed JSON, no network

Reads bench/oss-targets.json. For each target: a shallow fetch of the pinned commit into a temporary directory, one
`aegis scan` per policy profile, then the clone is deleted. Writes bench/oss-benchmark-results.json and
docs/OSS-PQC-BENCHMARK.md. bench/oss-triage.json holds the labelled sample the triage section reports.

Cloned code is data: it is never built, imported or executed. Hooks, symlinks, submodules, LFS and every transport
except https are off, and a checkout whose commit is not the pinned one is an error. A target that fails or times out
is recorded with its error; it never disappears from the table."""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
TARGETS = os.path.join(ROOT, "bench", "oss-targets.json")
RESULTS = os.path.join(ROOT, "bench", "oss-benchmark-results.json")
TRIAGE = os.path.join(ROOT, "bench", "oss-triage.json")
DOC = os.path.join(ROOT, "docs", "OSS-PQC-BENCHMARK.md")
POLICIES = ("nist-default", "cnsa-2.0")
ALGORITHMS = {"RSA_KEYGEN": "RSA", "ECDSA": "ECDSA", "ED25519": "Ed25519", "ECDH_X25519": "X25519"}
SAMPLE_PER_TARGET = 4
SAMPLE_SALT = "2"  # change it whenever the scanner was tuned on the last sample, so the next one is unseen
REPO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$")
SHA = re.compile(r"^[0-9a-f]{40}$")
_GIT = ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.symlinks=false", "-c", "protocol.allow=never",
        "-c", "protocol.https.allow=always", "-c", "credential.helper=", "-c", "filter.lfs.smudge=",
        "-c", "filter.lfs.process=", "-c", "filter.lfs.required=false"]


def load_targets(path=TARGETS) -> dict:
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    for t in doc["targets"]:
        if not REPO.match(t["repo"]) or not SHA.match(t["commit"]):
            raise ValueError(f"bad target {t!r}: need owner/name and a full commit SHA")
    if len({t["repo"].lower() for t in doc["targets"]}) != len(doc["targets"]):
        raise ValueError("duplicate repository in the target list")
    return doc


def fetch(target: dict, dest: str, timeout: int) -> None:
    """The pinned commit's files in `dest`, without history."""
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_LFS_SKIP_SMUDGE": "1"}

    def git(*args):
        r = subprocess.run([*_GIT, "-C", dest, *args], capture_output=True, text=True, timeout=timeout, env=env)
        if r.returncode:
            raise RuntimeError(f"git {args[0]} failed: {r.stderr.strip()[-200:]}")
        return r.stdout.strip()
    git("init", "-q")
    git("fetch", "-q", "--depth", "1", "--no-tags", "--no-recurse-submodules",
        f"https://github.com/{target['repo']}.git", target["commit"])
    git("checkout", "-q", "--detach", "FETCH_HEAD")
    head = git("rev-parse", "HEAD")
    if head != target["commit"]:
        raise RuntimeError(f"checked out {head}, not the pinned commit")


def scan(tree: str, policy: str, out: str, timeout: int) -> tuple[dict, float]:
    """`aegis scan` as a subprocess, so the time is what a user sees. Runs from ROOT: nothing in the clone is importable."""
    start = time.monotonic()
    r = subprocess.run([sys.executable, "-m", "aegis", "scan", tree, "--out", out, "--policy", policy], cwd=ROOT,
                       capture_output=True, text=True, timeout=timeout)
    seconds = time.monotonic() - start
    path = os.path.join(out, "inventory.json")
    if not os.path.exists(path):
        raise RuntimeError(f"aegis scan exited {r.returncode} with no inventory: {(r.stderr or r.stdout).strip()[-200:]}")
    with open(path, encoding="utf-8") as f:
        return json.load(f), seconds


def _count(findings) -> dict:
    c = collections.Counter(ALGORITHMS.get(f["rule"], "other") for f in findings)
    return {k: c.get(k, 0) for k in (*ALGORITHMS.values(), "other")}


def measure(inv: dict, seconds: float) -> dict:
    """One policy's numbers. "ranked" findings are confidence >= threshold, not in a test file or test-like code: the plan's input."""
    from aegis.cbom import build_cbom, summary
    from aegis.findings import ranked
    rk = ranked(inv["findings"])
    cbom = build_cbom(inv, "target")
    pol = inv.get("policy") or {}
    return {"seconds": round(seconds, 2), "findings": len(inv["findings"]), "ranked": len(rk),
            "hndl": sum(bool(f["harvest_now_decrypt_later"]) for f in rk),
            "tnfl": sum(bool(f.get("trust_now_forge_later")) for f in rk),
            "tnfl_long_lived": sum(f.get("tnfl_horizon") == "long-lived" for f in rk),
            "not_scanned": inv["files_not_scanned"]["total"],
            "algorithms": {"ranked": _count(rk), "all": _count(inv["findings"])},
            "cbom": {**summary(cbom), "bytes": len(json.dumps(cbom))},
            "pqc_present": inv.get("pqc_present", {}).get("algorithms", []),
            "disallowed_parameter_sets": {v["algorithm"]: len(v["sites"]) for v in pol.get("violations", [])}}


def sample(repo: str, inv: dict, n=SAMPLE_PER_TARGET) -> list[dict]:
    """A reproducible sample of ranked findings for triage: lowest SHA-256 of salt + repo + finding id first."""
    from aegis.findings import ranked
    key = lambda f: hashlib.sha256(f"{SAMPLE_SALT}|{repo}|{f['id']}".encode()).hexdigest()  # noqa: E731
    return [{"repo": repo, "id": f["id"], "rule": f["rule"], "file": f["file"], "line": f["line"],
             "snippet": f["snippet"].strip()[:160]} for f in sorted(ranked(inv["findings"]), key=key)[:n]]


def run_target(target: dict, timeout: int) -> tuple[dict, list[dict]]:
    row = {k: target[k] for k in ("repo", "language", "category", "commit")}
    picked = []
    try:
        with tempfile.TemporaryDirectory(prefix="aegis-oss-", ignore_cleanup_errors=True) as td:
            tree = os.path.join(td, "tree")
            os.mkdir(tree)
            start = time.monotonic()
            fetch(target, tree, timeout)
            row["fetch_seconds"] = round(time.monotonic() - start, 2)
            for policy in POLICIES:
                inv, seconds = scan(tree, policy, os.path.join(td, policy), timeout)
                row.setdefault("files_scanned", inv["files_scanned"])
                row.setdefault("lines_scanned", inv["lines_scanned"])
                row.setdefault("policies", {})[policy] = measure(inv, seconds)
                if policy == POLICIES[0]:
                    picked = sample(target["repo"], inv)
        row["status"] = "ok"
    except subprocess.TimeoutExpired as e:
        row.update(status="timeout", error=f"{e.cmd[0]} exceeded {timeout} s")
    except Exception as e:  # recorded in the table, never dropped
        row.update(status="error", error=f"{type(e).__name__}: {e}"[:300])
    return row, picked


def _pct(a, b):
    return "n/a" if not b else f"{100 * a / b:.0f}%"


def render(results: dict, triage: dict | None) -> str:
    ok = [r for r in results["targets"] if r["status"] == "ok"]
    bad = [r for r in results["targets"] if r["status"] != "ok"]
    base = lambda r: r["policies"]["nist-default"]  # noqa: E731
    cnsa = lambda r: r["policies"]["cnsa-2.0"]  # noqa: E731
    total = lambda f: sum(f(r) for r in ok)  # noqa: E731
    names = list(ALGORITHMS.values())
    env = results["environment"]
    out = ["# OSS PQC readiness benchmark", "",
           "<!-- Generated by `python tools/oss_benchmark.py --render`. Edit bench/oss-triage.json or the tool, not this file. -->", "",
           f"What `aegis scan` reports on {len(results['targets'])} well-known open source repositories, each at a pinned commit "
           f"([bench/oss-targets.json](../bench/oss-targets.json), pinned {results['pinned_on']}).", "",
           "**This is a cryptography inventory, not a list of vulnerabilities.** RSA, ECDSA, Ed25519 and X25519 are secure "
           "against today's computers. A high count often means a project's job is cryptography. The numbers count lines of "
           "code, so they do not rank projects by safety, and the scanner has false positives: read the "
           "[triage](#false-positive-triage) before quoting any of them.", "",
           "## Summary", "",
           "| | |", "|---|---|",
           f"| Repositories scanned | {len(ok)} of {len(results['targets'])} |",
           f"| Files and lines | {total(lambda r: r['files_scanned']):,} files, {total(lambda r: r['lines_scanned']):,} lines |",
           f"| All findings | {total(lambda r: base(r)['findings']):,} |",
           f"| Ranked findings (confidence ≥ 0.8, not test or example code) | {total(lambda r: base(r)['ranked']):,} |",
           f"| Repositories with at least one ranked finding | {sum(base(r)['ranked'] > 0 for r in ok)} |",
           f"| Repositories that already name ML-KEM, ML-DSA or SLH-DSA | {sum(bool(base(r)['pqc_present']) for r in ok)} |",
           f"| Repositories naming a parameter set `cnsa-2.0` does not allow | {sum(bool(cnsa(r)['disallowed_parameter_sets']) for r in ok)} |",
           f"| Median scan time | {_median([base(r)['seconds'] for r in ok]):.1f} s |", "",
           "Ranked findings by language:", "",
           "| Language | Repositories | Ranked | HNDL | TNFL | " + " | ".join(names) + " | Other |",
           "|---|---|---|---|---|" + "---|" * (len(names) + 1)]
    for lang in sorted({r["language"] for r in ok}):
        rs = [r for r in ok if r["language"] == lang]
        s = lambda f: sum(f(base(r)) for r in rs)  # noqa: E731
        out.append(f"| {lang} | {len(rs)} | {s(lambda p: p['ranked']):,} | {s(lambda p: p['hndl']):,} | {s(lambda p: p['tnfl']):,} | "
                   + " | ".join(f"{s(lambda p, a=a: p['algorithms']['ranked'][a]):,}" for a in (*names, "other")) + " |")
    out += ["", "**HNDL** (harvest now, decrypt later) counts key exchange and encryption: traffic recorded today can be read "
            "later. **TNFL** (trust now, forge later) counts signatures. A finding can be both, because RSA does both. "
            "\"Other\" is TLS, X.509, JWT algorithm names, DSA/DH, weak hashes and AES-ECB.", "",
            "## Results", "",
            "Ranked findings under `nist-default`. Time is one `aegis scan`, including Python start-up. Not scanned counts "
            "source files in languages Aegis does not read, or that it could not open or examine.", "",
            "| Repository | Language | Lines | Scan (s) | All | Ranked | HNDL | TNFL | " + " | ".join(names)
            + " | CBOM assets / locations | PQC named | Not scanned |",
            "|---|---|---|---|---|---|---|---|" + "---|" * len(names) + "---|---|---|"]
    for r in sorted(ok, key=lambda r: (r["language"], r["repo"].lower())):
        p = base(r)
        out.append(f"| [{r['repo']}](https://github.com/{r['repo']}/tree/{r['commit']}) | {r['language']} | {r['lines_scanned']:,} | "
                   f"{p['seconds']:.1f} | {p['findings']:,} | {p['ranked']:,} | {p['hndl']:,} | {p['tnfl']:,} | "
                   + " | ".join(f"{p['algorithms']['ranked'][a]:,}" for a in names)
                   + f" | {p['cbom']['assets']} / {p['cbom']['locations']:,} | {', '.join(p['pqc_present']) or '–'} | {p['not_scanned']:,} |")
    if bad:
        out += ["", "Failed targets:", "", "| Repository | Status | Reason |", "|---|---|---|"]
        out += [f"| {r['repo']} | {r['status']} | {r['error'].replace('|', '/')} |" for r in bad]
    viol = [(r["repo"], cnsa(r)["disallowed_parameter_sets"]) for r in ok if cnsa(r)["disallowed_parameter_sets"]]
    out += ["", "## Under `--policy cnsa-2.0`", "",
            "The profile changes the target parameter sets (ML-KEM-1024, ML-DSA-87), not what is detected, so the counts above "
            "are the same. It also flags post-quantum parameter sets that are too small for it. Lines that name one, test files "
            "and constants included:", ""]
    out += (["| Repository | Parameter sets (lines) |", "|---|---|"]
            + [f"| {repo} | {', '.join(f'{k} ({n})' for k, n in v.items())} |" for repo, v in viol]) if viol else ["None."]
    out += ["", "## False-positive triage", ""] + _render_triage(triage, ok)
    out += ["", "## Method and limits", "",
            "- **Reproduce:** `python tools/oss_benchmark.py` (network, about "
            f"{max(1, round(results['wall_seconds'] / 60))} minutes with `--jobs {env['jobs']}`). Findings are deterministic for a "
            "commit and an Aegis version; timings are not.",
            f"- **Environment:** Aegis {env['aegis']} development tree (not a release), Python {env['python']}, {env['platform']}, {env['jobs']} scans in parallel. "
            "Parallel scans make each time longer than a single scan would be.",
            "- **Selection:** chosen by hand for being well known and for using cryptography, networking or neither. It is not a "
            "random sample, so do not read percentages as facts about open source.",
            "- **Coverage:** source text only. Cryptography inside dependencies, generated code or C libraries is not counted. "
            "Submodules and Git LFS files are not fetched.",
            "- **Recall is not measured here:** this shows what the scanner found, not what it missed. Measured precision and recall "
            "on labelled code are in [MEASUREMENTS.md](MEASUREMENTS.md).", ""]
    return "\n".join(out)


def _median(xs):
    xs = sorted(xs)
    n = len(xs)
    return 0.0 if not n else xs[n // 2] if n % 2 else (xs[n // 2 - 1] + xs[n // 2]) / 2


def _render_triage(triage, ok) -> list[str]:
    if not triage:
        return ["No labelled sample yet."]
    labels, rows = triage["labels"], triage["findings"]
    by = collections.Counter(r["label"] for r in rows)
    verdict = lambda r: labels[r["label"]]["verdict"]  # noqa: E731
    v = collections.Counter(verdict(r) for r in rows)
    n = len(rows)
    # The scanner corpora count weak hashes and TLS/X.509/JWT set-up as correct findings.
    corpus = v["real"] + v["depends"] + sum(r["rule"] == "SHA1_MD5" and r["label"] == "hash-or-symmetric" for r in rows)
    with open(os.path.join(ROOT, "bench", "measurements.json"), encoding="utf-8") as f:
        held = f"{json.load(f)['scanner']['heldout']['confirmed']['precision']:.0%}"
    # True of the one labelled sample that predates these extensions, and of no later one.
    dated = ([f"Labelled on {triage['labelled_on']}, before .tsx, .jsx, .mjs, .cjs, .mts, .cts, .cxx and C++ header files "
              "(.hpp, .hh, .hxx) were read, so the sample has no findings from them.", ""]
             if triage["labelled_on"] == "2026-12-21" else [])
    out = [f"{n} ranked findings, up to {SAMPLE_PER_TARGET} per repository and picked by hash rather than by eye, were read one by "
           "one. Where the line alone was unclear, the surrounding code was opened. "
           f"Labelled by: {triage['labelled_by']}. Labels and lines: [bench/oss-triage.json](../bench/oss-triage.json).", "",
           *dated,
           "| Verdict | Count | Share |", "|---|---|---|",
           f"| **Real**: quantum-vulnerable cryptography | {v['real']} | {_pct(v['real'], n)} |",
           f"| **Depends**: TLS, X.509 or JWT code whose algorithm is chosen elsewhere | {v['depends']} | {_pct(v['depends'], n)} |",
           f"| **False positive** | {v['false']} | {_pct(v['false'], n)} |", "",
           f"**Against the published precision:** counted the way the [labelled corpora](MEASUREMENTS.md) count, with weak hashes "
           f"and TLS, X.509 or JWT set-up as correct, {corpus} of {n} ({_pct(corpus, n)}) are right. The held-out corpus gives {held}, and is no longer unseen (see that page). "
           "Real projects are harder for the scanner than that corpus, so expect results on your own code to look more like this "
           "section.", "",
           "Small repositories weigh as much as large ones in this sample, so these shares are not the precision over all "
           "findings.", "",
           "| Label | Verdict | Count | Meaning |", "|---|---|---|---|"]
    order = {"real": 0, "depends": 1, "false": 2}
    for k, d in sorted(labels.items(), key=lambda kv: (order[kv[1]["verdict"]], -by[kv[0]])):
        out.append(f"| {k} | {d['verdict']} | {by[k]} | {d['meaning']} |")
    if triage.get("demoted_sample"):
        d = triage["demoted_sample"]
        c = collections.Counter(x["verdict"] for x in d)
        out += ["", f"**What the name check costs:** {len(d)} findings that the `name_only` check removed from the ranking were labelled the "
                f"same way. {c['real']} were real, {c['depends']} ({_pct(c['depends'], len(d))}) belonged to TLS or X.509 set-up, and "
                f"{c['false']} ({_pct(c['false'], len(d))}) were only names. So the check does drop some set-up lines, mostly next to "
                "others in the same file that still rank."]
    out += ["", "By rule:", "", "| Rule | Sampled | Real | Depends | False positive |", "|---|---|---|---|---|"]
    for rule in sorted({r["rule"] for r in rows}):
        c = collections.Counter(verdict(r) for r in rows if r["rule"] == rule)
        out.append(f"| {rule} | {sum(c.values())} | {c['real']} | {c['depends']} | {c['false']} |")
    out += ["", "One example of each false-positive label:", ""]
    commits = {t["repo"]: t["commit"] for t in ok}
    for k, d in labels.items():
        ex = next((r for r in rows if r["label"] == k and r["repo"] in commits), None)
        if ex and d["verdict"] == "false":
            url = f"https://github.com/{ex['repo']}/blob/{commits[ex['repo']]}/{ex['file']}#L{ex['line']}"
            out.append(f"- **{k}** ({ex['rule']}): [{ex['repo']} `{ex['file']}:{ex['line']}`]({url}), `{ex['snippet'].replace('`', chr(39))}`")
    all_, rk = (sum(r["policies"]["nist-default"][k] for r in ok) for k in ("findings", "ranked"))
    out += ["", f"The scanner had already set aside {all_ - rk:,} of {all_:,} findings ({_pct(all_ - rk, all_)}) before ranking: test files, "
            "comments, string literals and names it could not tie to a cryptography import. They stay in `inventory.json` "
            "and do not reach the plan or the CBOM."]
    return out + [""] + triage.get("notes", [])


def _load(path):
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def write_doc(results):
    with open(DOC, "w", encoding="utf-8") as f:
        f.write(render(results, _load(TRIAGE)))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--only", action="append", metavar="OWNER/NAME", help="scan only this target (repeatable) and merge it into the results")
    ap.add_argument("--jobs", type=int, default=3, help="targets in parallel (default 3)")
    ap.add_argument("--timeout", type=int, default=600, help="seconds for each fetch step and each scan (default 600)")
    ap.add_argument("--render", action="store_true", help="only rewrite the Markdown from the committed results")
    ap.add_argument("--sample-out", metavar="FILE", help="also write the unlabelled triage sample here")
    a = ap.parse_args(argv)
    old = _load(RESULTS)
    if a.render:
        write_doc(old)
        return 0
    doc = load_targets()
    todo = [t for t in doc["targets"] if not a.only or t["repo"] in a.only]
    if a.only and len(todo) != len(set(a.only)):
        ap.error("--only names a repository that is not in bench/oss-targets.json")
    start, rows, picked = time.monotonic(), [], []
    with concurrent.futures.ThreadPoolExecutor(max(1, a.jobs)) as pool:
        for done in concurrent.futures.as_completed([pool.submit(run_target, t, a.timeout) for t in todo]):
            row, s = done.result()
            rows.append(row)
            picked += s
            print(f"{row['repo']}: {row['status']}" + (f" ranked={row['policies'][POLICIES[0]]['ranked']} in "
                  f"{row['policies'][POLICIES[0]]['seconds']} s" if row["status"] == "ok" else f" {row['error']}"), flush=True)
    wall = round(time.monotonic() - start)
    if a.only and old:
        new = {r["repo"]: r for r in rows}
        rows = [new.get(r["repo"], r) for r in old["targets"]] + [r for k, r in new.items() if k not in {o["repo"] for o in old["targets"]}]
        wall = old["wall_seconds"]
    from aegis import __version__
    results = {"schema": 1, "pinned_on": doc["pinned_on"], "wall_seconds": wall,
               "environment": {"aegis": __version__, "python": platform.python_version(),
                               "platform": f"{platform.system()} {platform.machine()}", "jobs": a.jobs},
               "targets": sorted(rows, key=lambda r: (r["language"], r["repo"].lower()))}
    with open(RESULTS, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=1)
        f.write("\n")
    if a.sample_out:
        with open(a.sample_out, "w", encoding="utf-8") as f:
            json.dump(sorted(picked, key=lambda p: p["repo"].lower()), f, indent=1)
    write_doc(results)
    failed = [r["repo"] for r in rows if r["status"] != "ok"]
    print(f"{len(rows) - len(failed)}/{len(rows)} scanned in {wall} s -> {os.path.relpath(DOC, ROOT)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
