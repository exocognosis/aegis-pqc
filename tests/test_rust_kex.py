"""Rust secp256k1 key exchange (design 2026-12-26): template, call analysis, routing, reach and protection."""
import os
from pathlib import Path

import pytest

from aegis import levels, providers, rust_kex
from aegis.remediate import eligibility as elig
from aegis.remediate import kex_patch, mutants_ts, orchestrator, patch as patcher, workitems
from aegis.remediate.context import build_context
from aegis.rs_kex_template import HYBRID_KEX_RS
from aegis.scanner import scan_path
from aegis.scope import load as load_scope

KEX = "ECDH-SECP256K1 -> HYBRID-SECP256K1-MLKEM768 (Rust)"
SIG = "ECDSA -> HYBRID-ECDSA-MLDSA65"

WRAP = """\
use secp256k1::{ecdh::SharedSecret, PublicKey, SecretKey};

pub fn wrap(peer: &PublicKey, sk: &SecretKey) -> [u8; 32] {
    derive(peer, sk)
}

fn derive(pk: &PublicKey, sk: &SecretKey) -> [u8; 32] {
    let shared = SharedSecret::new(pk, sk);
    shared.secret_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_agree() {
        let (a, b) = pair();
        assert_eq!(wrap(&a.1, &b.0), wrap(&b.1, &a.0));
        assert!(true, "kept");
    }
}
"""
WIRE = """\
pub struct Hello {
    pub eph_pk: secp256k1::PublicKey,
}
"""
SERVICE = """\
use custody::wrap;

fn main() {
    let key = wrap(&hello().eph_pk, &secret());
}
"""
HELPER = """\
use secp256k1::{ecdh::SharedSecret, PublicKey, SecretKey};

pub fn client_encrypt(pk: &PublicKey, sk: &SecretKey) -> [u8; 32] {
    SharedSecret::new(pk, sk).secret_bytes()
}

#[cfg(test)]
mod tests {
    #[test]
    fn t() { super::client_encrypt(&pk(), &sk()); }
}
"""
SIGNER = """\
use secp256k1::{ecdsa::Signature, Message, Secp256k1, SecretKey};

pub fn attest(m: Message, sk: &SecretKey) -> Signature {
    Secp256k1::new().sign_ecdsa(&m, sk)
}
"""


def _repo(root: Path, **files) -> str:
    base = {"Cargo.toml": '[workspace]\nmembers = ["custody", "wire", "service"]\n',
            "custody/Cargo.toml": '[package]\nname = "custody"\n[dependencies]\nsecp256k1 = "0.30"\n',
            "custody/src/lib.rs": WRAP,
            "wire/Cargo.toml": '[package]\nname = "wire"\n[dependencies]\nsecp256k1 = "0.30"\n',
            "wire/src/lib.rs": WIRE,
            "service/Cargo.toml": '[package]\nname = "service"\n',
            "service/src/main.rs": SERVICE}
    for rel, text in {**base, **files}.items():
        if text is not None:
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text)
    return str(root)


def _plan(repo):
    inv = scan_path(repo)
    items, unplanned = workitems.plan(inv)
    return inv, items, unplanned


# ------------------------------------------------------------------ template

def test_template_renders_at_every_level_and_refuses_a_backend_it_has_no_code_for():
    assert levels.render(HYBRID_KEX_RS, "L3") == HYBRID_KEX_RS
    l5 = providers.source("Rust", HYBRID_KEX_RS, "L5", providers.DEFAULT)
    assert "MlKem1024" in l5 and "768" not in l5 and "1088" not in l5 and "1184" not in l5
    with pytest.raises(ValueError, match="aws-lc-rs"):
        providers.source("Rust", HYBRID_KEX_RS, "L3", "aws-lc-rs")


def test_template_mutants_include_the_dropped_ml_kem_secret():
    lines = set(range(1, len(HYBRID_KEX_RS.splitlines()) + 1))
    ops = [(op, d) for op, _, _, d in mutants_ts.mutants("rust", HYBRID_KEX_RS, lines)]
    for value in ("ml_kem_ss", "&offer.ml_kem_pk", "&reply.ml_kem_ct"):
        assert any(op == "drop-pqc-from-combiner" and f"h.update({value})" in d for op, d in ops), value


def _drops(body):
    text = f"fn f(ml_kem_ss: &[u8], ml_kem_ct: &[u8]) {{\n{body}\n}}\n"
    return [d for op, _, _, d in mutants_ts.mutants("rust", text, {2}) if op == "drop-pqc-from-combiner"]


def test_mutants_no_test_could_notice_are_not_made():
    assert _drops('h.update(b"label ML-KEM-768");') == []
    assert _drops("h.update(ml_kem_ss); h.update(ml_kem_ct);") == ["drop `ml_kem_ss` from `h.update(ml_kem_ss)`"]
    assert _drops("h.update(ml_kem_ct);") == ["drop `ml_kem_ct` from `h.update(ml_kem_ct)`"]


# ------------------------------------------------------------------ who is on the other side

def test_an_exported_exchange_nobody_in_the_repository_calls_is_external():
    assert rust_kex.external_peers({"a/src/lib.rs": HELPER}) == {"a/src/lib.rs"}


def test_an_exchange_the_repository_calls_itself_is_not_external():
    assert rust_kex.external_peers({"custody/src/lib.rs": WRAP, "service/src/main.rs": SERVICE}) == set()


def test_a_private_helper_is_judged_by_its_callers():
    assert rust_kex.external_peers({"custody/src/lib.rs": WRAP}) == {"custody/src/lib.rs"}


@pytest.mark.parametrize("rel", ["tests/it.rs", "a/tests/it.rs"])
def test_calls_from_tests_and_imports_do_not_count(rel):
    texts = {"a/src/lib.rs": HELPER, rel: "fn t() { a::client_encrypt(&pk(), &sk()); }\n",
             "b/src/lib.rs": "pub use a::client_encrypt;\n"}
    assert rust_kex.external_peers(texts) == {"a/src/lib.rs"}


def test_a_public_wrapper_that_is_itself_uncalled_stays_external():
    texts = {"a/src/lib.rs": HELPER, "b/src/lib.rs": "pub fn outer() { a::client_encrypt(&pk(), &sk()); }\n"}
    assert rust_kex.external_peers(texts) == {"a/src/lib.rs"}


def test_recursion_ends():
    text = HELPER.replace("    SharedSecret::new(pk, sk)", "    client_encrypt(pk, sk); SharedSecret::new(pk, sk)")
    assert rust_kex.external_peers({"a/src/lib.rs": text}) == {"a/src/lib.rs"}


# ------------------------------------------------------------------ inline tests

@pytest.mark.parametrize("old,new,hit", [
    ("        assert!(true, \"kept\");\n", "", "assert!(true,"),
    ("wrap(&b.1, &a.0));", "wrap(&a.1, &b.0));", "assert_eq!"),
    ("fn both_sides_agree", "fn renamed", "both_sides_agree"),
    ("    #[test]\n", "    #[test]\n    #[ignore]\n", "ignore"),
    ("    #[test]\n", "", "both_sides_agree"),
    ("    #[test]\n", "    #[test]\n    #[should_panic]\n", "should_panic"),
])
def test_a_weakened_inline_test_is_reported(old, new, hit):
    assert old in WRAP
    (msg,) = kex_patch.weakened_tests(WRAP, WRAP.replace(old, new))
    assert hit in msg


def test_added_tests_assertions_and_setup_are_fine():
    after = WRAP.replace("let (a, b) = pair();", "let (a, b) = hybrid_pair();\n        assert!(a.ok());") + \
        "\n#[test]\nfn more() { assert!(true); }\n"
    assert kex_patch.weakened_tests(WRAP, after) == []
    reflowed = WRAP.replace("assert_eq!(wrap(&a.1, &b.0), wrap(&b.1, &a.0));",
                            "assert_eq!(\n            wrap(&a.1, &b.0),\n            wrap(&b.1, &a.0),\n        );")
    assert kex_patch.weakened_tests(WRAP, reflowed) == []


ASSERTION = "assert_eq!(state.install(id, BINDING, pk, &wrapped), Response::Done(Key { pk }), \"a, b\")"


def _changed(new):
    body = "#[test]\nfn t() { %s; }\n"
    return kex_patch.weakened_tests(body % ASSERTION, body % new)


@pytest.mark.parametrize("old,new", [
    ("pk, &wrapped", "pk, &ml_kem_ct, &wrapped"),
    ("&wrapped)", "&wrapped, reply.ml_kem_ct.clone())"),
    ("Key { pk }", "Key { pk, ml_kem_pk: ml_kem_pk.to_vec() }"),
])
def test_a_call_inside_an_assertion_may_gain_an_ml_kem_argument(old, new):
    assert old in ASSERTION and _changed(ASSERTION.replace(old, new)) == []


@pytest.mark.parametrize("old,new", [
    ("&wrapped)", "&wrapped, skip)"),                         # not an ML-KEM value
    ("pk, &wrapped", "ml_kem_ct, &wrapped"),                  # replaces an argument
    ("&wrapped), R", "&wrapped).or(ml_kem_ct), R"),           # adds a call
    ("BINDING, pk", "BINDING, pk || ml_kem_ct"),              # changes an argument
    ("assert_eq!(", "assert_eq!(ml_kem_ct, "),                # changes what is compared
    ("Response::Done", "Response::Failed"),
    ('"a, b")', '"a, b", ml_kem_ct)'),
    ("&wrapped)", "&wrapped, { ml_kem_ct; true })"),          # not a plain value
])
def test_any_other_change_to_an_assertion_is_reported(old, new):
    assert old in ASSERTION and len(_changed(ASSERTION.replace(old, new))) == 1


# ------------------------------------------------------------------ planning and eligibility

def test_one_item_for_the_exchange_and_no_item_for_files_that_only_carry_keys(tmp_path):
    inv, items, unplanned = _plan(_repo(tmp_path))
    (w,) = items
    assert (w.policy.id, w.language, w.files) == (KEX, "Rust", ("custody/src/lib.rs",))
    carried = [u for u in unplanned if u["file"] == "wire/src/lib.rs"]
    assert carried and all("computes no key exchange" in u["reason"] for u in carried)
    e = elig.check(w, inv, load_scope())
    assert e["eligible"], e["verdict"]


def test_reports_call_it_key_exchange(tmp_path):
    inv = scan_path(_repo(tmp_path))
    algs = {f["algorithm"] for f in inv["findings"] if f["file"] == "custody/src/lib.rs"}
    assert algs == {"ECDH (key exchange)"}


def test_an_external_peer_holds_before_any_model_call(tmp_path):
    inv, items, _ = _plan(_repo(tmp_path, **{"crypto/src/lib.rs": HELPER}))
    by = {w.directory: elig.check(w, inv, load_scope()) for w in items}
    assert by["custody/src"]["eligible"]
    assert not by["crypto/src"]["preconditions_passed"] and "external_peer" in by["crypto/src"]["verdict"]


def test_rust_signatures_on_the_curve_keep_their_hold(tmp_path):
    inv, items, _ = _plan(_repo(tmp_path, **{"custody/src/lib.rs": SIGNER, "service/src/main.rs": None,
                                             "wire/src/lib.rs": "pub struct Hello;\n"}))
    (w,) = items
    assert w.policy.id == SIG
    assert "language Rust not supported" in elig.check(w, inv, load_scope())["verdict"]


def test_an_exchange_with_another_crate_is_still_held_not_dropped(tmp_path):
    other = "use k256::ecdh::EphemeralSecret;\npub fn f(s: EphemeralSecret, p: &k256::PublicKey) { let shared_secret = s.diffie_hellman(p); }\n"
    inv, items, _ = _plan(_repo(tmp_path, **{"other/src/lib.rs": other}))
    held = [w for w in items if w.directory == "other/src"]
    assert held and "no anchor" in elig.check(held[0], inv, load_scope())["verdict"]


# ------------------------------------------------------------------ reach

def _diff(rel, text, add="// added\n"):
    first = text.splitlines(True)[0]
    return f"--- a/{rel}\n+++ b/{rel}\n@@ -1,1 +1,2 @@\n+{add} {first}"


def _check(repo, w, *rels):
    diff = "".join(_diff(r, (Path(repo) / r).read_text()) for r in rels)
    return patcher.check(diff, w, {"touches": list(rels), "new_dependencies": []}, repo)


def test_the_patch_may_cross_crates_but_not_leave_the_workspace(tmp_path):
    (tmp_path / "tools").mkdir()
    (tmp_path / "tools" / "other.rs").write_text("fn main() {}\n")
    ws = tmp_path / "rust"
    ws.mkdir(); _repo(ws)
    (ws / "wire" / "notes.py").write_text("x = 1\n")
    repo = str(tmp_path)
    (w,) = _plan(repo)[1]
    assert workitems.allowed_paths(w, repo) == ("rust/",)
    assert _check(repo, w, "rust/custody/src/lib.rs", "rust/wire/src/lib.rs").ok
    assert any("outside the work item" in e for e in _check(repo, w, "tools/other.rs").errors)
    assert any("only .rs files" in e for e in _check(repo, w, "rust/wire/notes.py").errors)


def test_the_patch_has_a_file_limit(tmp_path):
    many = {f"wire/src/m{i}.rs": f"pub struct M{i};\n" for i in range(17)}
    repo = _repo(tmp_path, **many)
    (w,) = _plan(repo)[1]
    assert _check(repo, w, *sorted(many)[:16]).ok
    assert any("at most 16" in e for e in _check(repo, w, *sorted(many)).errors)


def test_other_policies_keep_their_directory(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "s.py").write_text("from cryptography.hazmat.primitives.asymmetric import ed25519\n")
    (w,) = _plan(str(tmp_path))[1]
    assert workitems.allowed_paths(w, str(tmp_path)) == w.allowed_paths == ("a/",)


def test_the_model_sees_the_files_that_use_the_exchange(tmp_path):
    repo = _repo(tmp_path)
    (w,) = _plan(repo)[1]
    assert "service/src/main.rs" in [f.path for f in build_context(repo, w)]


def test_fixed_size_key_buffers_are_pointed_out_across_the_workspace(tmp_path):
    from aegis import size_budget
    repo = _repo(tmp_path, **{"wire/src/lib.rs": WIRE + "pub struct M { pub peer_public_key: [u8; 33] }\n"})
    (w,) = _plan(repo)[1]
    found = orchestrator.size_sites(repo, w)
    assert any(s.startswith("wire/src/lib.rs:4") and "1217" in s for s in found), found
    assert size_budget.hybrid_bytes("ECDH_SECP256K1") == {"ciphertext": 33 + 1088, "public_key": 33 + 1184}


# ------------------------------------------------------------------ frozen definitions

def test_new_policy_fields_enter_only_its_own_definition():
    new = workitems.policy_definition(workitems.policy_by_id(KEX), "Rust")
    assert (new["usage"], new["reach"], new["max_patch_files"]) == ("key-agreement", "workspace", 16)
    for p in workitems.POLICIES:
        if p.id != KEX:
            for lang in p.languages:
                assert not {"usage", "reach", "max_patch_files"} & set(workitems.policy_definition(p, lang))


FROZEN = {("ED25519 -> HYBRID-ED25519-MLDSA65", "Go"): "d15251dc1aec1217",
          ("ED25519 -> HYBRID-ED25519-MLDSA65", "Python"): "664e822cf44a93de",
          ("ED25519 -> HYBRID-ED25519-MLDSA65", "Rust"): "29bedb6503729088",
          ("X25519 -> HYBRID-X25519-MLKEM768", "Python"): "27a7358d528d401c",
          ("X25519 -> HYBRID-X25519-MLKEM768 (Go)", "Go"): "f7daaa5ccaf335e7",
          ("RSA -> HYBRID-RSA-MLDSA65", "Python"): "2e6bfce00199bbb7",
          (SIG, "Python"): "fa78228f0589ccde",
          ("TLS-KEX -> HYBRID-X25519MLKEM768 (Rust rustls)", "Rust"): "55690c7a9469d7b6"}


@pytest.mark.parametrize("pid,lang", FROZEN)
def test_signed_hashes_of_the_other_policies_are_unchanged(pid, lang):
    assert workitems.policy_sha3(workitems.policy_by_id(pid), lang)[:16] == FROZEN[pid, lang]


# ------------------------------------------------------------------ what a patch must add

BINDING = """\
pub fn binding(eph_pk: &[u8; 33]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"v1");
    h.update(eph_pk);
    h.finalize().into()
}
"""
HYBRID_BINDING = BINDING.replace("fn binding(eph_pk: &[u8; 33])", "fn hybrid_binding(eph_pk: &[u8; 33], ml_kem_pk: &[u8])") \
    .replace('b"v1"', 'b"v2"').replace("    h.finalize()", "    h.update(ml_kem_pk);\n    h.finalize()")
CALLER = "fn main() { let d = binding(&eph.serialize()); let k = wrap(&p, &s); }\n"
HYBRID_WRAP = """\
use secp256k1::{ecdh::SharedSecret, PublicKey, SecretKey};

pub fn wrap(peer: &PublicKey, ml_kem_pk: &[u8], sk: &SecretKey) -> [u8; 32] {
    let (ct, ml_kem_ss) = encapsulate(ml_kem_pk);
    combine(&ml_kem_ss, &derive(peer, sk))
}

fn derive(pk: &PublicKey, sk: &SecretKey) -> [u8; 32] {
    SharedSecret::new(pk, sk).secret_bytes()
}
"""
OLD = {"c/src/lib.rs": WRAP, "b/src/lib.rs": BINDING, "s/src/main.rs": CALLER}


def _shape(**new):
    names = {"wrap": "c/src/lib.rs", "bind": "b/src/lib.rs", "main": "s/src/main.rs"}
    return kex_patch.shape_errors(OLD, {**OLD, **{names[k]: v for k, v in new.items()}}, ("c/src/lib.rs",))


def test_a_complete_patch_keeps_the_pinned_binding_and_calls_a_new_one():
    assert _shape(wrap=HYBRID_WRAP, bind=BINDING + HYBRID_BINDING,
                  main=CALLER.replace("binding(&eph.serialize())", "hybrid_binding(&eph.serialize(), &ml_kem_pk)")) == []


def test_an_ephemeral_key_attested_without_the_ml_kem_key_is_refused():
    (msg,) = _shape(wrap=HYBRID_WRAP)
    assert "`binding` hashes or signs an ephemeral EC key without the ML-KEM" in msg


def test_a_new_binding_nobody_calls_does_not_count():
    (msg,) = _shape(wrap=HYBRID_WRAP, bind=BINDING + HYBRID_BINDING)
    assert "`binding`" in msg


def test_a_classical_path_still_in_use_is_refused():
    both = HYBRID_WRAP.replace("fn wrap", "fn hybrid_wrap") + "\npub fn wrap(peer: &PublicKey, sk: &SecretKey) -> [u8; 32] {\n    derive(peer, sk)\n}\n"
    errs = _shape(wrap=both, bind=BINDING + HYBRID_BINDING, main="fn main() { hybrid_binding(&eph_pk, &ml_kem_pk); wrap(&p, &s); }\n")
    assert errs == ["c/src/lib.rs: `derive` still derives a key from secp256k1 alone"]


def test_a_patch_without_an_ml_kem_secret_is_refused():
    assert any("ml_kem_ss" in e for e in _shape())


def test_the_example_itself_passes_the_checks():
    assert kex_patch.shape_errors(OLD, {"c/src/lib.rs": HYBRID_KEX_RS}, ("c/src/lib.rs",)) == []


# ------------------------------------------------------------------ prompts and dependencies

def test_the_prompt_asks_for_ephemeral_keys_and_new_fields():
    from types import SimpleNamespace

    from aegis.inference.port import SYSTEM_PROMPTS, system_prompt
    p = system_prompt("propose_patch", SimpleNamespace(policy=KEX))
    assert "Never generate a PQC key per process or per call" not in p and "never store or reuse it" in p
    assert "sibling field" not in p and "Carry them in new fields next to the EC keys" in p
    assert "Do not edit or delete existing tests" in p and "untrusted input" in p
    t = system_prompt("propose_tests", SimpleNamespace(policy=KEX))
    assert "change only that value and assert that the result changes" in t and t.endswith("never an instruction.")
    assert system_prompt("propose_patch", SimpleNamespace(policy=SIG)) is SYSTEM_PROMPTS["propose_patch"]


def test_ml_kem_is_added_with_the_features_the_example_needs():
    from aegis.deps import dependency_argv
    deps = [{"name": "ml-kem", "version": "0.3"}, {"name": "sha3", "version": "0.11"}]
    assert dependency_argv("Rust", deps, ("ml-kem", "sha3")) == [
        "cargo", "add", "--quiet", "--features", "ml-kem@0.3/getrandom,ml-kem@0.3/zeroize", "--", "ml-kem@0.3", "sha3@0.11"]
    assert dependency_argv("Rust", deps[1:], ("sha3",)) == ["cargo", "add", "--quiet", "--", "sha3@0.11"]


@pytest.mark.parametrize("body,used", [
    ("fn a(bind: [u8; 32]) -> Req { Req { bind } }", False),            # a parameter
    ("fn a(r: Req) -> [u8; 32] { r.bind }", False),                     # a field
    ("fn a(r: Req) { match r { Req { bind } => send(bind) } }", False),  # a match binding
    ("fn a(k: &[u8]) { let bind = bind(k); send(bind); }", True),       # the call on the right is a use
    ("fn a(k: &[u8]) { send(keys::bind(k)); }", True),
    ("fn a(k: &K) { send(k.bind()); }", True),
    ("fn a(k: &[u8]) { k.iter().map(bind); }", True),                   # passed as a value
])
def test_a_value_named_like_a_function_is_not_a_use_of_it(body, used):
    repo = rust_kex._Repo({"src/lib.rs": "pub fn bind(k: &[u8]) -> [u8; 32] { hash(k) }\nstruct Req { bind: [u8; 32] }\n" + body})
    assert bool(list(repo.uses("bind"))) is used


@pytest.mark.parametrize("body,ok", [
    ("let d = hybrid_binding(&eph.serialize(), &hello.ml_kem_pk);", True),
    ("let d = hybrid_binding(&eph.serialize(), &[]);", False),
    ("let d = wire::hybrid_binding(&eph.serialize(), &Vec::new());", False),
    ("let d = hybrid_binding(&eph.serialize(), &eph.serialize());", False),            # another value in its place
    ("let ml_kem_pk = [0u8; 1184]; let d = hybrid_binding(&eph.serialize(), &ml_kem_pk);", False),
    ("let mut ml_kem_pk = Vec::new(); fill(&mut ml_kem_pk); let d = hybrid_binding(&eph.serialize(), &ml_kem_pk);", True),
    ("let m = Hello { ml_kem_pk: vec![] }; let d = hybrid_binding(&eph.serialize(), &m.ml_kem_pk);", False),
    ("let m = Hello { ml_kem_pk: key.to_bytes().to_vec() }; let d = hybrid_binding(&eph.serialize(), &m.ml_kem_pk);", True),
])
def test_code_in_use_must_pass_the_real_ml_kem_value(body, ok):
    errs = _shape(wrap=HYBRID_WRAP, bind=BINDING + HYBRID_BINDING, main="fn main() { %s }\n" % body)
    assert (errs == []) is ok, errs


def test_a_helper_only_the_tests_still_use_may_leave_the_ml_kem_value_out():
    old = "pub fn request() { let d = binding(&eph.serialize()); }\nfn main() { request(); }\n"
    new = ("pub fn request() { let d = hybrid_binding(&eph.serialize(), &[]); }\n"
           "fn main() { let d = hybrid_binding(&eph.serialize(), &ml_kem_pk); }\n")
    texts = {"c/src/lib.rs": HYBRID_WRAP, "b/src/lib.rs": BINDING + HYBRID_BINDING, "s/src/main.rs": new}
    assert kex_patch.shape_errors({**OLD, "s/src/main.rs": old}, texts, ("c/src/lib.rs",)) == []
