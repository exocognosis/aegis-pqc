"""Rust TLS key exchange: which crates can be moved to hybrid X25519MLKEM768 by a fixed template, and the edits.

Two patterns, both read from the manifests, the lockfile, the vendored rustls manifest and the crate's syntax tree:

RS-TLS-PREFER-001     the crate builds on rustls 0.23 with aws-lc-rs, which offers the hybrid group last and sends only an
                      X25519 key share. The rustls feature `prefer-post-quantum` puts the hybrid first: one manifest line.
RS-TLS-WEBSOCKET-001  a tokio-tungstenite client that calls `connect_async` over native-tls or rustls with the system
                      roots. Its calls go to a helper module with the same signature (aegis/tls_template.py).

Anything not recognised exactly raises TlsHold with the reason. Nothing here runs code, uses the network or calls a
model; the gate (aegis/remediate/tls_run.py) decides whether an edit ships."""
from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field

from .. import tls_template as tpl
from ..deps import ManifestError, _cargo_closure
from ..findings import is_test_path
from .mutants import Mutant

PREFER, WEBSOCKET = "RS-TLS-PREFER-001", "RS-TLS-WEBSOCKET-001"
FEATURE = "prefer-post-quantum"
FALLBACK_WS = "0.24.0"  # first choice when no newer locked version compiles: closest API to older releases
WS_ROOTS = "rustls-tls-native-roots"
NEW_DEPS = {"rustls": {"version": "0.23.27", "default-features": False, "features": ["aws_lc_rs", "std", "tls12"]},
            "rustls-native-certs": {"version": "0.8"}}
_WS_OTHER = {"connect_async_with_config", "connect_async_tls_with_config", "client_async_tls",
             "client_async_tls_with_config", "Connector", "native_tls"}


class TlsHold(ValueError):
    """Why the template does not apply. The text becomes the HOLD verdict."""


@dataclass(frozen=True)
class Crate:
    name: str
    directory: str       # repository-relative
    project: str         # the workspace (or package) root cargo runs in, repository-relative ("" = repository root)
    manifest: dict
    workspace: dict      # [workspace.dependencies] of the project

    @property
    def manifest_path(self) -> str:
        return _join(self.directory, "Cargo.toml")

    @property
    def root_manifest(self) -> str:
        return _join(self.project, "Cargo.toml")


@dataclass
class Edit:
    pattern: str
    files: dict                       # path -> new text (sources and manifests; cargo updates the lockfile)
    mutants: list = field(default_factory=list)
    call_sites: tuple = ()
    note: str = ""


def _join(*parts) -> str:
    return os.path.normpath(os.path.join(*parts)).replace("\\", "/")


def _read(root: str, rel: str) -> str:
    with open(os.path.join(root, rel), encoding="utf-8") as f:
        return f.read()


def find_crate(root: str, project: str, package: str) -> Crate:
    top = tomllib.loads(_read(root, _join(project, "Cargo.toml")))
    for rel in _cargo_closure(root, project):
        doc = tomllib.loads(_read(root, _join(rel, "Cargo.toml")))
        if (doc.get("package") or {}).get("name") == package:
            return Crate(package, "" if rel == "." else rel.replace("\\", "/"), project, doc,
                         (top.get("workspace") or {}).get("dependencies") or {})
    raise TlsHold(f"package {package} is not in the Cargo project at {project or 'the repository root'}")


def spec_of(crate: Crate, dep: str) -> dict | None:
    """The normal dependency as {version, features, default-features, workspace}, workspace inheritance applied."""
    raw = (crate.manifest.get("dependencies") or {}).get(dep)
    if raw is None:
        return None
    s = {"version": raw} if isinstance(raw, str) else dict(raw)
    if s.get("workspace"):
        up = crate.workspace.get(dep)
        up = {"version": up} if isinstance(up, str) else dict(up or {})
        s = {**up, **{k: v for k, v in s.items() if k != "features"},
             "features": [*up.get("features", []), *s.get("features", [])]}
    s.setdefault("features", [])
    return s


def locked_versions(root: str, project: str, dep: str) -> list[str]:
    pkgs = tomllib.loads(_read(root, _join(project, "Cargo.lock"))).get("package", [])
    return sorted({p["version"] for p in pkgs if p["name"] == dep}, key=_ver)


def _ver(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v.split("-")[0].split("+")[0])[:3])


def _locked_for(root: str, crate: Crate, dep: str) -> str:
    """The version of `dep` the lockfile gives this crate."""
    pkgs = tomllib.loads(_read(root, _join(crate.project, "Cargo.lock"))).get("package", [])
    own = next((p for p in pkgs if p["name"] == crate.name and "source" not in p), {})
    for d in own.get("dependencies", []):
        name, _, version = d.partition(" ")
        if name == dep:
            return version.split(" ")[0] or locked_versions(root, crate.project, dep)[0]
    raise TlsHold(f"{dep} is not locked for {crate.name}; update Cargo.lock first")


def _enabled(table: dict, spec: dict) -> set:
    todo = list(spec["features"]) + (["default"] if spec.get("default-features", True) else [])
    out: set = set()
    while todo:
        f = todo.pop()
        if f not in out:
            out.add(f)
            todo += table.get(f, [])
    return out


def feature_gates(crate: Crate, dep: str) -> list[str]:
    """The crate features that name an optional dependency; [] when it is always built (or only has its implicit one)."""
    raw = (crate.manifest.get("dependencies") or {}).get(dep)
    if not (isinstance(raw, dict) and raw.get("optional") is True):
        return []
    return sorted(f for f, on in (crate.manifest.get("features") or {}).items()
                  if any(x in (dep, f"dep:{dep}") or x.startswith(dep + "/") for x in on))


def check_features(crate: Crate, features, dep: str | None, flag: str) -> None:
    """TlsHold for a feature the crate does not have, or when `dep` is behind features that are all off."""
    table = crate.manifest.get("features") or {}
    optional = {k for k, v in (crate.manifest.get("dependencies") or {}).items()
                if isinstance(v, dict) and v.get("optional") is True}
    for f in features:
        if f not in table and f not in optional:
            raise TlsHold(f"{crate.name} has no feature {f}")
    gates = feature_gates(crate, dep) if dep else []
    if gates and not set(gates) & _enabled(table, {"features": list(features)}):
        raise TlsHold(f"{dep} is only built with one of the features {', '.join(gates)}, and none of them is on by "
                      f"default: choose with {flag}")


# ------------------------------------------------------------------ sources

def _sources(root: str, crate: Crate) -> dict:
    out = {}
    for d, dirs, files in os.walk(os.path.join(root, crate.directory, "src")):
        dirs[:] = sorted(x for x in dirs if not os.path.islink(os.path.join(d, x)))
        for f in sorted(files):
            rel = os.path.relpath(os.path.join(d, f), root).replace("\\", "/")
            if f.endswith(".rs") and not is_test_path(rel) and not os.path.islink(os.path.join(d, f)):
                out[rel] = _read(root, rel)
    return out


def _parse(text: str):
    from ..ts_detect import _parsers
    return _parsers()["Rust"].parse(text.encode()).root_node


def _nodes(node):
    """Syntax nodes in source order, `#[cfg(test)]` items skipped."""
    todo = [node]
    while todo:
        n = todo.pop()
        yield n
        kids, skip = [], False
        for c in n.children:
            if c.type == "attribute_item":
                skip = skip or re.search(rb"cfg\s*\(\s*test\s*\)", c.text) is not None
                continue
            if c.type in ("line_comment", "block_comment"):
                continue
            if not skip:
                kids.append(c)
            skip = False
        todo += reversed(kids)


def _names(text: str) -> dict:
    """identifier text -> list of nodes (code only)."""
    out: dict = {}
    for n in _nodes(_parse(text)):
        if n.type in ("identifier", "type_identifier", "field_identifier"):
            out.setdefault(n.text.decode(), []).append(n)
    return out


def default_driver(root: str, crate: Crate) -> str | None:
    """Aegis's own driver, when the crate takes its provider from `aws_lc_rs::default_provider()` and changes nothing."""
    found = False
    for text in _sources(root, crate).values():
        names = _names(text)
        if "kx_groups" in names:
            return None
        found = found or any(re.search(rb"\baws_lc_rs\s*::\s*default_provider$", n.parent.text)
                             for n in names.get("default_provider", ()))
    return tpl.DEFAULT_PROVIDER_DRIVER if found and spec_of(crate, "rustls") else None


# ------------------------------------------------------------------ manifests

def _entry_span(text: str, header: str, key: str) -> tuple[int, int]:
    """Character span of `key = value` in the table `header`; the value may span lines."""
    at, table = 0, ""
    lines = text.splitlines(keepends=True)
    for i, line in enumerate(lines):
        s = line.split("#", 1)[0].strip()
        if re.fullmatch(r"\[[^\[\]]+\]", s) or s.startswith("[["):
            table = s
        elif table == header and re.match(rf"{re.escape(key)}\s*=", s):
            chunk = ""
            for more in lines[i:]:
                chunk += more
                try:
                    tomllib.loads(chunk)
                    return at, at + len(chunk)
                except tomllib.TOMLDecodeError:
                    continue
        at += len(line)
    raise TlsHold(f"no plain `{key} = ...` entry under {header}")


def _render(name: str, spec: dict) -> str:
    """One dependency line; arrays are broken over lines past 80 columns, as `taplo fmt` does."""
    def value(v, wrap):
        if isinstance(v, list):
            return ("[\n" + "".join(f'  "{x}",\n' for x in v) + "]") if wrap else "[" + ", ".join(f'"{x}"' for x in v) + "]"
        return str(v).lower() if isinstance(v, bool) else f'"{v}"'
    if set(spec) == {"version"}:
        return f'{name} = "{spec["version"]}"\n'
    one = f"{name} = {{ " + ", ".join(f"{k} = {value(v, False)}" for k, v in spec.items()) + " }\n"
    return one if len(one) <= 81 else (f"{name} = {{ " + ", ".join(f"{k} = {value(v, True)}" for k, v in spec.items()) + " }\n")


def _checked(before: str, after: str, header: tuple, expected: dict) -> str:
    """The edited manifest must parse to the original with exactly `expected` changed in one table."""
    want = tomllib.loads(before)
    table = want
    for k in header:
        table = table[k]
    table.update(expected)
    if tomllib.loads(after) != want:
        raise TlsHold("the manifest edit changed more than the TLS dependency")
    return after


def _extend_feature(text: str, feature: str, more: list) -> str:
    """Append entries to one array of [features], keeping its layout."""
    a, b = _entry_span(text, "[features]", feature)
    old = text[a:b]
    m = re.search(r"\[(.*?)(,?)(\s*)\]", old, re.S)
    if not m or not m.group(1).strip():
        raise TlsHold(f"feature {feature} has no list to extend")
    indent = re.search(r"\n([ \t]*)\S[^\n]*$", m.group(1))
    sep = f",\n{indent.group(1)}" if indent else ", "
    new = old[:m.end(1)] + "".join(f'{sep}"{x}"' for x in more) + m.group(2) + old[m.start(3):]
    return _checked(text, text[:a] + new + text[b:], ("features",),
                    {feature: [*next(iter(tomllib.loads(old).values())), *more]})


def prefer(root: str, crate: Crate, vendor_dir: str) -> Edit:
    spec = spec_of(crate, "rustls")
    if spec is None:
        raise TlsHold(f"{crate.name} does not depend on rustls directly")
    version = _locked_for(root, crate, "rustls")
    path = os.path.join(vendor_dir, f"rustls-{version}", "Cargo.toml")
    try:
        with open(path, "rb") as f:
            table = tomllib.load(f).get("features", {})
    except OSError:
        raise TlsHold(f"rustls {version} is not in the vendored set") from None
    on = _enabled(table, spec)
    if FEATURE not in table:
        raise TlsHold(f"rustls {version} has no `{FEATURE}` feature; a newer rustls is needed first")
    if FEATURE in on:
        raise TlsHold(f"rustls `{FEATURE}` is already enabled, yet the ClientHello is not hybrid: needs review")
    if "aws_lc_rs" not in on:
        raise TlsHold("rustls is built without aws-lc-rs, the only bundled provider with ML-KEM: needs review")
    raw = crate.manifest["dependencies"]["rustls"]
    shared = isinstance(raw, dict) and raw.get("workspace")
    rel, header = ((crate.root_manifest, ("workspace", "dependencies")) if shared
                   else (crate.manifest_path, ("dependencies",)))
    before = _read(root, rel)
    a, b = _entry_span(before, f"[{'.'.join(header)}]", "rustls")
    old = before[a:b]
    m = re.search(r"\bfeatures\s*=\s*\[(.*?)(,?)(\s*)\]", old, re.S)
    if not m or not m.group(1).strip():
        raise TlsHold("the rustls entry has no feature list to extend")
    indent = re.search(r"\n([ \t]*)\S[^\n]*$", m.group(1))
    more = f',\n{indent.group(1)}"{FEATURE}"{m.group(2)}' if indent else f', "{FEATURE}"{m.group(2)}'
    new = old[:m.end(1)] + more + old[m.start(3):]
    entry = next(iter(tomllib.loads(old).values()))
    after = _checked(before, before[:a] + new + before[b:], header,
                     {"rustls": {**entry, "features": [*entry["features"], FEATURE]}})
    line = before[:a].count("\n") + 1
    mutant = Mutant("m01-kx-feature-off", "kx-feature-off", rel, line, before, f"rustls feature {FEATURE} removed")
    return Edit(PREFER, {rel: after}, [mutant], (),
                "shared by every workspace member that inherits rustls" if shared else "")


def _use_parts(node):
    """The use_declaration around a node, or None."""
    while node is not None and node.type != "use_declaration":
        node = node.parent
    return node


def _reroute(rel: str, text: str) -> tuple[str, int]:
    """Send this file's `tokio_tungstenite::connect_async` to the helper. Returns (new text, sites changed)."""
    names = _names(text)
    for other in sorted(_WS_OTHER & set(names)):
        raise TlsHold(f"{rel}:{names[other][0].start_point[0] + 1}: `{other}` is not a call shape the template handles")
    raw, edits, called = text.encode(), [], None
    for n in names.get("connect_async", ()):
        where = f"{rel}:{n.start_point[0] + 1}"
        use, parent = _use_parts(n), n.parent
        if use is None:
            if parent.type == "scoped_identifier":
                if parent.text != b"tokio_tungstenite::connect_async":
                    raise TlsHold(f"{where}: `{parent.text.decode()}` is not a call shape the template handles")
                edits.append((parent.start_byte, parent.end_byte, b"crate::hybrid_tls::connect_async"))
            if parent.type == "call_expression" and called is None:
                called = where
            continue  # a plain name: bound by the import handled below
        body = use.text
        if parent.type == "use_as_clause" or not re.match(rb"(?:pub(?:\([a-z]+\))?\s+)?use\s+tokio_tungstenite\s*::", body):
            raise TlsHold(f"{where}: this import of connect_async is not one the template handles")
        if body.startswith(b"pub"):
            raise TlsHold(f"{where}: connect_async is re-exported from the crate's API")
        line = b"use crate::hybrid_tls::connect_async;"
        if parent.type == "scoped_identifier" and parent.parent == use:
            edits.append((use.start_byte, use.end_byte, line))
            continue
        if not (parent.type == "use_list" and parent.parent.type == "scoped_use_list" and parent.parent.parent == use):
            raise TlsHold(f"{where}: this import of connect_async is not one the template handles")
        items = [c for c in parent.children if c.is_named and c != n]
        if not items:
            edits.append((use.start_byte, use.end_byte, line))
            continue
        if len(items) == 1 and items[0].type != "self":
            edits.append((parent.start_byte, parent.end_byte, items[0].text))
        else:
            kids = parent.children
            i = kids.index(n)
            a, b = (n.start_byte, kids[i + 2].start_byte) if kids[i + 1].type == "," and kids[i + 2].type != "}" else (
                kids[i - 2].end_byte, n.end_byte)
            edits.append((a, b, b""))
        last = use  # a group of its own after the run of imports keeps `cargo fmt` satisfied
        while last.next_sibling is not None and last.next_sibling.type == "use_declaration":
            last = last.next_sibling
        pad = b" " * use.start_point[1]
        edits.append((last.end_byte, last.end_byte, b"\n\n" + pad + line))
    if called and not edits:
        raise TlsHold(f"{called}: connect_async is called without an explicit tokio_tungstenite import in this file")
    for a, b, new in sorted(edits, reverse=True):
        raw = raw[:a] + new + raw[b:]
    return raw.decode(), sum(1 for e in edits if b"hybrid_tls::connect_async" in e[2])


def _declare_module(text: str, gates=()) -> str:
    """Add `mod hybrid_tls;` to a crate root, in a group of its own, behind the features that build its dependencies."""
    conds = [f'feature = "{g}"' for g in gates]
    decl = ((f"#[cfg({conds[0]})]\n" if len(conds) == 1 else f"#[cfg(any({', '.join(conds)}))]\n") if conds else "").encode()
    decl += b"mod hybrid_tls;"
    root = _parse(text)
    kids = [c for c in root.children if c.type not in ("line_comment", "block_comment")]
    if any(c.type == "mod_item" and b"hybrid_tls" in c.text.split(b"{")[0] for c in kids):
        raise TlsHold("the crate already has a hybrid_tls module")
    mods = [c for c in kids if c.type == "mod_item" and c.text.endswith(b";")]
    uses = [c for c in kids if c.type == "use_declaration"]
    raw = text.encode()
    if mods or uses:
        at = (mods or uses)[-1].end_byte
        return (raw[:at] + b"\n\n" + decl + raw[at:]).decode()
    inner = [c for c in root.children if c.type == "inner_attribute_item" or c.text.startswith((b"//!", b"/*!"))]
    at = inner[-1].end_byte if inner else 0
    while 0 < at < len(raw) and raw[at - 1:at] != b"\n":
        at += 1
    return (raw[:at] + (b"\n" if at else b"") + decl + b"\n" + (b"" if raw[at:at + 1] == b"\n" else b"\n")
            + raw[at:]).decode()


def websocket_versions(root: str, crate: Crate) -> list[str]:
    """tokio-tungstenite versions to try, in order: the one in use when it already speaks rustls 0.23, else every locked
    one that does (newest first: nothing new to review), then the release closest to the old API."""
    now = _locked_for(root, crate, "tokio-tungstenite")
    if _ver(now) >= (0, 23):
        return [now]
    new = [v for v in reversed(locked_versions(root, crate.project, "tokio-tungstenite")) if _ver(v) >= (0, 23)]
    return new + ([] if FALLBACK_WS in new else [FALLBACK_WS])


def websocket(root: str, crate: Crate, version: str) -> Edit:
    deps = crate.manifest.get("dependencies") or {}
    raw = deps.get("tokio-tungstenite")
    if raw is None:
        raise TlsHold(f"{crate.name} does not depend on tokio-tungstenite directly")
    if isinstance(raw, str) or raw.get("workspace") or not isinstance(raw.get("version"), str):
        raise TlsHold("tokio-tungstenite is not declared with a version and TLS features in the crate's own manifest")
    feats = raw.get("features", [])
    known = {"native-tls", WS_ROOTS}
    tls = [f for f in feats if "tls" in f]
    if not tls or not set(tls) <= known:
        raise TlsHold(f"tokio-tungstenite TLS features {tls or 'none'}: only {', '.join(sorted(known))} are handled")
    if clash := sorted(set(NEW_DEPS) & set(deps)):
        raise TlsHold(f"{crate.name} already depends on {', '.join(clash)}: needs review")
    lib = (crate.manifest.get("lib") or {}).get("path", "src/lib.rs")
    sources = _sources(root, crate)
    top = next((p for p in (_join(crate.directory, lib), _join(crate.directory, "src/main.rs")) if p in sources), None)
    if top is None:
        raise TlsHold("no src/lib.rs or src/main.rs crate root")
    helper = _join(os.path.dirname(top), tpl.HELPER_PATH)
    if os.path.exists(os.path.join(root, helper)):
        raise TlsHold(f"{helper} already exists")
    if crate.manifest["package"].get("edition", "2015") == "2015":  # `crate::` paths need 2018
        raise TlsHold("Rust 2015 edition")
    files, sites = {}, []
    for rel, text in sources.items():
        new, n = _reroute(rel, text)
        if n:
            if top.endswith("lib.rs") and rel.startswith((_join(crate.directory, "src/main.rs"), _join(crate.directory, "src/bin/"))):
                raise TlsHold(f"{rel}: connect_async is called in a binary next to a library")
            files[rel] = new
            sites.append(rel)
    if not sites:
        raise TlsHold("no `tokio_tungstenite::connect_async` call in the crate's own code")
    files[helper] = tpl.HELPER

    keep = [f for f in feats if f not in known]
    if _ver(_locked_for(root, crate, "tokio-tungstenite")) < (0, 21) and "url" in deps and "url" not in keep:
        keep.append("url")  # `url::Url` requests became an opt-in feature in 0.21
    entry = {**raw, "version": version if _ver(version) != _ver(raw["version"]) and _ver(raw["version"])[:2] < (0, 23)
             else raw["version"], "features": [WS_ROOTS, *keep]}
    before = _read(root, crate.manifest_path)
    a, b = _entry_span(before, "[dependencies]", "tokio-tungstenite")
    gates = feature_gates(crate, "tokio-tungstenite")  # an optional client stays optional, with all it needs
    new = {k: {**v, "optional": True} for k, v in NEW_DEPS.items()} if gates else NEW_DEPS
    added = {"tokio-tungstenite": entry, **new}
    text = "".join(_render(k, v) for k, v in added.items())
    after = _checked(before, before[:a] + text + before[b:], ("dependencies",),
                     {k: v["version"] if set(v) == {"version"} else v for k, v in added.items()})
    for g in gates:
        after = _extend_feature(after, g, [f"dep:{k}" for k in NEW_DEPS])
    files[crate.manifest_path] = after

    muts = []
    def add(op, path, source, what):
        old = files[path].splitlines()
        line = next((i for i, (x, y) in enumerate(zip(old, source.splitlines()), 1) if x != y), 1)
        muts.append(Mutant(f"m{len(muts) + 1:02d}-{op}", op, path, line, source, what))
    for op, text, swap, what in tpl.HELPER_MUTANTS:
        assert tpl.HELPER.count(text) == 1, op
        add(op, helper, tpl.HELPER.replace(text, swap), what)
    for rel in sites:
        new = "crate::hybrid_tls::connect_async"
        for i in range(files[rel].count(new)):
            parts = files[rel].split(new)
            add("call-site-reverted", rel, new.join(parts[:i + 1]) + "tokio_tungstenite::connect_async" + new.join(parts[i + 1:]),
                f"call site {i + 1} in {rel} uses tokio_tungstenite's own connector")
    files[top] = _declare_module(files.get(top, sources[top]), gates)
    for i, m in enumerate(muts):  # a mutant of the crate root must keep the module declaration
        if m.path == top:
            muts[i] = Mutant(m.id, m.operator, m.path, m.line, _declare_module(m.source, gates), m.description)
    return Edit(WEBSOCKET, files, muts, tuple(sites))


def pick(root: str, crate: Crate) -> str:
    """Which pattern a crate is a candidate for: rustls used directly wins, then a WebSocket client."""
    if spec_of(crate, "rustls") is not None and any("rustls" in _names(t) for t in _sources(root, crate).values()):
        return PREFER
    if spec_of(crate, "tokio-tungstenite") is not None:
        return WEBSOCKET
    raise TlsHold(f"{crate.name}: neither rustls nor tokio-tungstenite is used directly; no TLS template applies")


__all__ = ["PREFER", "WEBSOCKET", "TlsHold", "Crate", "Edit", "find_crate", "pick", "prefer", "websocket",
           "websocket_versions", "default_driver", "feature_gates", "check_features", "ManifestError"]
