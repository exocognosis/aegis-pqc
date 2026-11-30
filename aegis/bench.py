"""Benchmark suite: the numbers a sales or audit conversation asks for.
Scan throughput, primitive timings and sizes for all three FIPS standards,
and hybrid signature overhead against the classical baseline."""
import time, statistics
def _t(fn, n=20):
    ts=[]
    for _ in range(n):
        t=time.perf_counter(); fn(); ts.append(time.perf_counter()-t)
    return round(statistics.median(ts)*1000, 3)
def run_benchmarks(sample_path):
    from .scanner import scan_path
    from pqcrypto.sign import ml_dsa_65, slh_dsa_sha2_128f
    from pqcrypto.kem import ml_kem_768
    t=time.perf_counter(); inv=scan_path(sample_path); scan_ms=round((time.perf_counter()-t)*1000,1)
    mpk, msk = ml_dsa_65.keygen(); msg=b"benchmark payload"
    spk, ssk = slh_dsa_sha2_128f.keygen()
    kpk, ksk = ml_kem_768.keygen()
    return {
      "scan": {"sample_files": inv["files_scanned"], "sample_lines": inv["lines_scanned"], "wall_ms": scan_ms},
      "ml_dsa_65_fips_204": {"public_key_bytes": len(bytes(mpk)), "signature_bytes": len(bytes(ml_dsa_65.sign(msk, msg))),
                             "sign_ms_median": _t(lambda: ml_dsa_65.sign(msk, msg), 20),
                             "verify_ms_median": _t(lambda: ml_dsa_65.verify(mpk, msg, ml_dsa_65.sign(msk, msg)), 10)},
      "slh_dsa_sha2_128f_fips_205": {"public_key_bytes": len(bytes(spk)), "signature_bytes": len(bytes(slh_dsa_sha2_128f.sign(ssk, msg))),
                             "sign_ms_median": _t(lambda: slh_dsa_sha2_128f.sign(ssk, msg), 5)},
      "ml_kem_768_fips_203": {"public_key_bytes": len(bytes(kpk)),
                             "encaps_ms_median": _t(lambda: ml_kem_768.encaps(kpk), 20)},
      "classical_baseline": {"ed25519_signature_bytes": 64, "x25519_public_key_bytes": 32},
      "hybrid_overhead": {"ed25519_plus_ml_dsa_65_signature_bytes": 64 + len(bytes(ml_dsa_65.sign(msk, msg))),
                          "note": "Hybrid signatures carry both classical and PQC material; overhead is the price of surviving both worlds during transition."}}
