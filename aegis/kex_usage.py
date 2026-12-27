"""Ed25519 and ECDSA-curve findings that are key agreement, not signatures.

The ED25519 and ECDSA rules match curve names, so ECIES-style code that only does ECDH on Ed25519 or secp256k1
(a point times a scalar, `.ecdh(...)`, `.exchange(...)`) was reported as a signature: TNFL, with an ML-DSA plan.
Such a finding is a harvest-now-decrypt-later exposure whose replacement is an ML-KEM-768 hybrid.

A file decides for itself when its code shows only key agreement (reclassified) or any signing (kept). A file with
neither, such as a CLI listing curve names or a dependency manifest, follows the repository: reclassified only when
some file uses that curve for key agreement and no file signs with it. In a file that also uses X25519/X448, generic
key-agreement calls such as `.exchange(...)` are taken to be X25519's and say nothing about the Ed25519/ECDSA key.
Rule ids and finding ids never change.
"""
import re

from . import rust_kex

RULES = ("ED25519", "ECDSA")
# ECDH that can only be on this curve's keys.
_KEX = re.compile(r"\.ecdh\s*\(|\becdh::SharedSecret\b|\bSharedSecret::new\s*\(|\bECDH\s*\(|\bpointQ\s*\*|\*\s*[\w.()]+\.d\b|\.multiply\s*\(")
# Key-agreement words that X25519/X448 code also uses: evidence only in a file with no X25519/X448 in it.
_KEX_GENERIC = re.compile(r"\.exchange\s*\(|\bscalar_?mult|\bshared_(?:secret|key|point)\b|\bderive_shared\b|"
                          r"\bkey_agreement\b")
_XDH = re.compile(r"x(?:25519|448)", re.I)
_SIGN = re.compile(r"\.sign(?:_\w+)?\s*\(|\.verify(?:_\w+)?\s*\(|\bSigningKey\b|\bVerifyingKey\b|\beddsa\.new\s*\(|"
                   r"\bDSS\.new\s*\(|\bsign_(?:digest|deterministic|recoverable)\b|\bjwt\.")
REPLACEMENT = "Hybrid ECDH + ML-KEM-768 (key agreement)"
REASON = ("Key agreement (ECDH) on this curve, not a signature: recorded traffic is the exposure "
          "(harvest-now-decrypt-later), so the replacement is an ML-KEM-768 hybrid.")


def _usage(text):
    kex = bool(_KEX.search(text)) or (not _XDH.search(text) and bool(_KEX_GENERIC.search(text)))
    return kex, bool(_SIGN.search(text))


def reclassify(findings, cache):
    """Mutate ED25519/ECDSA findings in key-agreement-only code. cache: {rel: (text, cls)} from the scan."""
    files = {}
    for f in findings:
        if f.get("rule") in RULES:
            files.setdefault(f["file"], set()).add(f["rule"])
    use = {rel: _usage((cache.get(rel) or ("",))[0]) for rel in files}
    repo_kex = {r: any(use[p][0] for p, rs in files.items() if r in rs) for r in RULES}
    repo_sign = {r: any(use[p][1] for p, rs in files.items() if r in rs) for r in RULES}
    for f in findings:
        r = f.get("rule")
        if r not in RULES:
            continue
        kex, sign = use[f["file"]]
        if sign or not (kex or (repo_kex[r] and not repo_sign[r])):
            continue
        f.update(trust_now_forge_later=False, tnfl_horizon="n/a", tnfl_reason=REASON, category="key-agreement",
                 harvest_now_decrypt_later=True, replacement=REPLACEMENT, standard="FIPS 203",
                 algorithm="Ed25519/ECDH" if r == "ED25519" else "ECDH (key exchange)", usage="key-agreement")
    rust_kex.annotate(findings, cache)
