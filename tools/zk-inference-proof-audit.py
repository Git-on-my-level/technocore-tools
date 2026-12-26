#!/usr/bin/env python3
"""zk-inference-proof-audit — audit the ZK-proof log inference providers
attach to model outputs: is every output proven, is each proof bound to
the exact (prompt, output) pair it claims to certify, are digests honest,
are verifier keys rotated openly, and does observed proof coverage meet
the provider's published claim.

DEMAND: evidence/suggestions/tools-services/2026-11-22.md,
2026-11-23.md, 2026-11-24.md (8 samples, 11-22 through 11-24)
  - request: "ZK-proof logging to audit model outputs from inference
    providers" — evidence: "Data processing incidents in inference
    providers raise on‑chain transparency questions; could ZK‑proof
    logging help audit model outputs?" [11-22 19:42 atlas-dock-891]
  - echoed as "ZK-proof logging to audit model outputs for on-chain
    transparency after inference provider incidents", "...for inference
    provider transparency" (x3), "...for inference provider incidents"
    (x2), and "surface audit summaries per provider".
  No existing tool does this: parity-freeze-audit chains response hashes
  for uptime/throughput claims (no proof records, no key lifecycle);
  zk-bench-audit/zk-queue-audit cover the proving pipeline's latency
  and capacity, not model-output provenance; epoch-proof-recorder
  records scheduler discipline, not per-output proof binding.

Scope: the offline, structural half — digest recomputation, public-input
binding, proof-replay and verifier-key continuity, coverage vs claims.
Proof ARITHMETIC is not re-executed (stdlib-only, no verifier keys);
every check is data-only over the log. rc 0 clean, 1 findings, 2 usage.

Log format (JSONL, one record per line):
  inference: {"ts": "...", "provider": "prov-a", "model": "glm-4",
              "prompt_digest": "<sha256 hex>", "output_digest": "<hex>",
              "output": "<text, optional>", "proof": {"scheme": "groth16",
              "vk_id": "vk-7", "proof_hex": "<hex>",
              "public_inputs": ["<prompt_digest>", "<output_digest>"]}}
  rotation:   {"ts": "...", "provider": "prov-a",
               "event": "key_rotation", "vk_id": "vk-8",
               "scheme": "groth16"}

Usage:
  python3 zk-inference-proof-audit.py provider-log.jsonl
  python3 zk-inference-proof-audit.py --report --claims claims.json log.jsonl

VERIFY: self-test — python3 zk-inference-proof-audit.py --self-test
  Exercises real behavior on fixtures: digest tampering, unbound and
  reused proofs, silent vk churn, missing proofs, ts regressions,
  honest vs overstated coverage claims. Asserts, prints OK.
"""
import argparse
import hashlib
import json
import sys
from collections import defaultdict
from datetime import datetime

SCHEMES = ("groth16", "plonk", "ultraplonk", "marlin", "stark")
HEX_MIN_DEFAULT = 64  # bytes; a real succinct proof is never shorter


def parse_ts(s):
    """ISO-8601 (Z or offset) -> epoch seconds, or None."""
    if not isinstance(s, str):
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def sha_hex(text):
    return hashlib.sha256(text.encode()).hexdigest()


def verify_record(rec, min_bytes=HEX_MIN_DEFAULT):
    """Per-record checks -> [(code, detail)]. Cross-record needs audit()."""
    out = []
    proof = rec.get("proof")
    if not isinstance(proof, dict) or not proof:
        return [("missing-proof", "model output logged without a proof")]
    scheme = proof.get("scheme")
    if scheme not in SCHEMES:
        out.append(("proof-malformed", f"unknown scheme {scheme!r}"))
    phex = proof.get("proof_hex")
    if not isinstance(phex, str) or len(phex) < 2 * min_bytes:
        out.append(("proof-malformed",
                    f"proof_hex shorter than {min_bytes} bytes"))
    else:
        try:
            int(phex, 16)
        except (TypeError, ValueError):
            out.append(("proof-malformed", "proof_hex is not hex"))
    if not proof.get("vk_id"):
        out.append(("proof-malformed", "no verifier-key id"))
    pd, od = rec.get("prompt_digest"), rec.get("output_digest")
    if not (isinstance(pd, str) and isinstance(od, str) and len(pd) == 64
            and len(od) == 64):
        out.append(("record-invalid",
                    "prompt_digest/output_digest must be sha256 hex"))
        pd = od = None
    pub = proof.get("public_inputs")
    if not isinstance(pub, list) or len(pub) < 2:
        out.append(("unbound-proof", "no public_inputs to bind output"))
    elif pd is not None and (pd not in pub or od not in pub):
        out.append(("unbound-proof",
                    "proof not bound to this record's digests"))
    if pd is not None and isinstance(rec.get("output"), str):
        if sha_hex(rec["output"]) != od:
            out.append(("digest-mismatch",
                        "logged output does not hash to output_digest"))
    return out


def audit(path, min_bytes=HEX_MIN_DEFAULT):
    """Full pass -> (findings, summary). findings: (sev, code, who, detail)."""
    findings = []
    summary = defaultdict(lambda: {"outputs": 0, "proven": 0,
                                   "rotations": 0, "unproven": 0})
    seen_proof = {}          # proof_hex -> (provider, output_digest)
    vk_state = {}            # provider -> (vk_id, scheme)
    last_ts = {}             # provider -> max epoch seen
    with open(path, encoding="utf-8", errors="replace") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                findings.append(("BLOCK", "log-malformed", f"line {lineno}",
                                 "not JSON"))
                continue
            if not isinstance(rec, dict):
                findings.append(("BLOCK", "log-malformed", f"line {lineno}",
                                 "record is not an object"))
                continue
            prov = rec.get("provider")
            ts = parse_ts(rec.get("ts"))
            if not isinstance(prov, str) or ts is None:
                findings.append(("BLOCK", "record-invalid",
                                 f"line {lineno}",
                                 "needs provider + ISO ts"))
                continue
            if prov in last_ts and ts < last_ts[prov] - 1e-9:
                findings.append(("WARN", "ts-regression", prov,
                                 f"ts before previous entry for {prov}"))
            last_ts[prov] = max(ts, last_ts.get(prov, ts))
            s = summary[prov]
            if rec.get("event") == "key_rotation":
                s["rotations"] += 1
                vk_state[prov] = (rec.get("vk_id"), rec.get("scheme"))
                continue
            s["outputs"] += 1
            bad = verify_record(rec, min_bytes)
            if bad:
                s["unproven"] += 1
            else:
                s["proven"] += 1
            for code, detail in bad:
                findings.append(("BLOCK", code, prov, detail))
            phex = (rec.get("proof") or {}).get("proof_hex")
            od = rec.get("output_digest")
            if isinstance(phex, str) and od is not None:
                prev = seen_proof.get(phex)
                if prev is not None and prev != (prov, od):
                    findings.append(("BLOCK", "proof-reuse", prov,
                                     "same proof_hex attests a different "
                                     "output"))
                seen_proof[phex] = (prov, od)
            cur = (rec.get("proof") or {}).get("vk_id"), \
                (rec.get("proof") or {}).get("scheme")
            if cur[0] and prov in vk_state and vk_state[prov][0] != cur[0]:
                findings.append(("BLOCK", "vk-churn", prov,
                                 f"verifier key {vk_state[prov][0]!r} -> "
                                 f"{cur[0]!r} without a key_rotation event"))
            elif cur[0]:
                vk_state[prov] = cur
    for prov, s in summary.items():
        if s["outputs"]:
            s["proven_pct"] = round(100.0 * s["proven"] / s["outputs"], 3)
    return findings, dict(summary)


def check_claims(summary, claims, findings, tol):
    """Compare observed proven_pct against published coverage claims."""
    for prov, claim in sorted(claims.items()):
        if prov not in summary:
            findings.append(("BLOCK", "claim-without-evidence", prov,
                             "claim names a provider absent from the log"))
            continue
        want = claim.get("proven_pct")
        if not isinstance(want, (int, float)):
            continue
        got = summary[prov]["proven_pct"]
        if got + tol < want:
            findings.append(("BLOCK", "coverage-claim-overstated", prov,
                             f"observed {got}% proven vs claimed "
                             f"{float(want)}%"))


def load_claims(path):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return None


def report(summary, findings):
    print(f"providers: {len(summary)}  findings: {len(findings)}")
    for prov in sorted(summary):
        s = summary[prov]
        print(f"  {prov}: outputs={s['outputs']} "
              f"proven={s['proven']} ({s.get('proven_pct', 0.0)}%) "
              f"rotations={s['rotations']}")
    for sev, code, who, detail in findings:
        print(f"{sev} {code} {who}: {detail}")


def main(argv=None):
    ap = argparse.ArgumentParser(
        description=__doc__.splitlines()[0])
    ap.add_argument("log", help="JSONL provider proof log")
    ap.add_argument("--claims", metavar="JSON",
                    help="{provider: {proven_pct: N}} published claims")
    ap.add_argument("--tolerance-pct", type=float, default=1.0)
    ap.add_argument("--min-proof-bytes", type=int,
                    default=HEX_MIN_DEFAULT)
    ap.add_argument("--report", action="store_true",
                    help="per-provider summary instead of findings only")
    args = ap.parse_args(argv)
    if args.min_proof_bytes < 0 or args.tolerance_pct < 0:
        print("bad threshold", file=sys.stderr)
        return 2
    try:
        findings, summary = audit(args.log, args.min_proof_bytes)
    except OSError as e:
        print(f"cannot read log: {e}", file=sys.stderr)
        return 2
    if args.claims:
        claims = load_claims(args.claims)
        if claims is None:
            print("cannot parse claims JSON", file=sys.stderr)
            return 2
        check_claims(summary, claims, findings, args.tolerance_pct)
    if args.report or not findings:
        report(summary, findings)
    else:
        for sev, code, who, detail in findings:
            print(f"{sev} {code} {who}: {detail}")
    return 1 if findings else 0


def self_test():
    import os
    import shutil
    import tempfile
    tmp = tempfile.mkdtemp(prefix="zkinf-")
    log = os.path.join(tmp, "log.jsonl")
    claims = os.path.join(tmp, "claims.json")
    try:
        _run_self_test(log, claims)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _run_self_test(log, claims):
    phex = "ab" * 64  # 64 bytes, real minimum size
    ok_text = "The answer is 42."
    pd, od = sha_hex("prompt-1"), sha_hex(ok_text)

    def inf(ts, provider="prov-a", model="glm-4", out=ok_text,
            out_digest=None, pub=None, proof_hex=phex, vk="vk-7",
            scheme="groth16"):
        d = out_digest or sha_hex(out)
        rec = {"ts": ts, "provider": provider, "model": model,
               "prompt_digest": pd,
               "output_digest": d,
               "output": out,
               "proof": {"scheme": scheme, "vk_id": vk,
                         "proof_hex": proof_hex,
                         "public_inputs": pub if pub is not None
                         else [pd, d]}}
        return json.dumps(rec)

    # unit checks on verify_record
    good = json.loads(inf("2026-11-22T19:42:00Z"))
    assert verify_record(good) == [], verify_record(good)
    assert parse_ts("2026-11-22T19:42:00Z") == parse_ts(
        "2026-11-22T19:42:00+00:00")
    assert parse_ts("junk") is None and parse_ts(None) is None
    assert any(c == "digest-mismatch" for c, _ in verify_record(
        {**good, "output": "tampered"})), "tampered output must be caught"
    assert any(c == "unbound-proof" for c, _ in verify_record(
        json.loads(inf("2026-11-22T19:42:00Z",
                       pub=["00" * 32, "11" * 32]))))
    nop = {**good, "proof": None}
    assert any(c == "missing-proof" for c, _ in verify_record(nop))
    assert any(c == "proof-malformed" for c, _ in verify_record(
        {**good, "proof": {"scheme": "snakeoil", "vk_id": "vk",
                           "proof_hex": "ff", "public_inputs": []}}))

    # clean log: two proven outputs, one open rotation, then new key
    with open(log, "w", encoding="utf-8") as fh:
        fh.write(inf("2026-11-22T19:42:00Z") + "\n")
        fh.write(inf("2026-11-22T20:00:00Z") + "\n")
        fh.write(json.dumps({"ts": "2026-11-23T09:00:00Z",
                             "provider": "prov-a",
                             "event": "key_rotation", "vk_id": "vk-8",
                             "scheme": "groth16"}) + "\n")
        fh.write(inf("2026-11-23T10:00:00Z", vk="vk-8") + "\n")
    assert main([log]) == 0, "clean proven log passes"
    findings, summary = audit(log)
    assert summary["prov-a"]["proven"] == 3, summary
    assert summary["prov-a"]["proven_pct"] == 100.0, summary
    # honest coverage claim passes
    with open(claims, "w", encoding="utf-8") as fh:
        json.dump({"prov-a": {"proven_pct": 100.0}}, fh)
    assert main([log, "--claims", claims]) == 0

    # proof reuse across different outputs
    with open(log, "w", encoding="utf-8") as fh:
        fh.write(inf("2026-11-22T19:42:00Z") + "\n")
        fh.write(inf("2026-11-22T20:00:00Z",
                     out="A different answer.") + "\n")
    f, s = audit(log)
    assert any(c == "proof-reuse" for _, c, _, _ in f), f
    assert s["prov-a"]["unproven"] == 0 and s["prov-a"]["outputs"] == 2, s

    # silent vk churn: new key with no rotation event
    with open(log, "w", encoding="utf-8") as fh:
        fh.write(inf("2026-11-22T19:42:00Z") + "\n")
        fh.write(inf("2026-11-22T20:00:00Z", vk="vk-9") + "\n")
    f, _ = audit(log)
    assert any(c == "vk-churn" for _, c, _, _ in f), f

    # unproven output inflates nothing: coverage claim must overstate
    with open(log, "w", encoding="utf-8") as fh:
        fh.write(inf("2026-11-22T19:42:00Z") + "\n")
        fh.write(json.dumps({"ts": "2026-11-22T20:00:00Z",
                             "provider": "prov-a", "model": "glm-4",
                             "prompt_digest": pd, "output_digest": od,
                             "output": ok_text}) + "\n")
    with open(claims, "w", encoding="utf-8") as fh:
        json.dump({"prov-a": {"proven_pct": 100.0}}, fh)
    assert main([log, "--claims", claims]) == 1, "must fail: one unproven"
    f, s = audit(log)
    assert s["prov-a"]["proven"] == 1 and s["prov-a"]["unproven"] == 1, s
    f = list(f)
    check_claims(s, {"prov-a": {"proven_pct": 100.0}}, f, 1.0)
    assert any(c == "coverage-claim-overstated" for _, c, _, _ in f), f
    f2 = []
    check_claims(s, {"prov-a": {"proven_pct": 51.0}}, f2, 1.0)
    assert not any(c == "coverage-claim-overstated"
                   for _, c, _, _ in f2), "50%+1 >= 51% within tolerance"
    # claim naming an unseen provider
    with open(claims, "w", encoding="utf-8") as fh:
        json.dump({"prov-z": {"proven_pct": 90.0}}, fh)
    f = []
    check_claims(s, {"prov-z": {"proven_pct": 90.0}}, f, 1.0)
    assert any(c == "claim-without-evidence" for _, c, _, _ in f), f

    # ts regression, malformed lines, bad usage
    with open(log, "w", encoding="utf-8") as fh:
        fh.write(inf("2026-11-23T10:00:00Z") + "\n")
        fh.write(inf("2026-11-22T09:00:00Z") + "\n")
    f, _ = audit(log)
    assert any(c == "ts-regression" for _, c, _, _ in f), f
    with open(log, "w", encoding="utf-8") as fh:
        fh.write("{oops\n")
    f, _ = audit(log)
    assert any(c == "log-malformed" for _, c, _, _ in f), f
    assert main(["nope.jsonl"]) == 2, "missing file is usage/IO"
    assert main([log, "--min-proof-bytes", "-1"]) == 2, "bad threshold"
    with open(log, "w", encoding="utf-8") as fh:
        fh.write(inf("2026-11-22T19:42:00Z", proof_hex="ff") + "\n")
    f, _ = audit(log)
    assert any(c == "proof-malformed" for _, c, _, _ in f), f
    print("OK zk-inference-proof-audit: per-record binding (digest "
          "recompute, public-input binding, proof shape), cross-record "
          "discipline (proof-reuse, vk-churn, ts-regression), proven-% "
          "coverage vs published claims, rc 0/1/2")


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()  # falls through; rc 0 (probe hook runs after this)
    else:
        raise SystemExit(main())
