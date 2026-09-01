import json
from pathlib import Path
from ml_dsa.ml_dsa import ML_DSA_INTERNAL

internal = ML_DSA_INTERNAL()
BASE_DIR = Path(__file__).resolve().parent

PROMPT_FILE = BASE_DIR / "prompt_siggen.json"
EXPECTED_FILE = BASE_DIR / "expectedResults_siggen.json"
PARAMETER_SET = "ML-DSA-44"


def load_json(path):
    with open(path) as f:
        return json.load(f)


def build_expected_lookup(expected):
    """Index expectedResults.json by (tgId, tcId) for O(1) lookup."""
    lookup = {}
    for group in expected["testGroups"]:
        tg_id = group["tgId"]
        for test in group["tests"]:
            lookup[(tg_id, test["tcId"])] = test
    return lookup


def build_message_representative(message: bytes, ctx: bytes) -> bytes:
    """M' = 0x00 || len(ctx) || ctx || M, per FIPS 204 Algorithm 2 (ML-DSA.Sign),
    for the non-prehashed ('pure') external interface. ctx must be <= 255 bytes."""
    if len(ctx) > 255:
        raise ValueError("context too long (max 255 bytes)")
    return b"\x00" + len(ctx).to_bytes(1, "big") + ctx + message


def run_siggen_case(test, exp, group):
    """
    Run one sigGen (input, expected) pair through sign_internal(sk, M', rnd).

    Only two group shapes are handled:
      - signatureInterface == "internal" and externalMu == False:
            test["message"] IS the message representative M' already.
      - signatureInterface == "external" and preHash == "pure":
            build M' ourselves from test["message"] + test["context"].

    Everything else (mu-based internal signing, HashML-DSA/preHash external
    signing) is returned as skipped, since sign_internal has no path for them.
    """
    interface = group["signatureInterface"]
    pre_hash = group.get("preHash")
    external_mu = group.get("externalMu")

    sk = bytes.fromhex(test["sk"])

    # NOTE: not yet confirmed whether deterministic groups omit "rnd" entirely
    # (falling back to 32 zero bytes) or always include it explicitly --
    # verify this against your actual prompt_siggen.json.
    rnd = bytes.fromhex(test["rnd"]) if "rnd" in test else bytes(32)

    if interface == "internal" and external_mu is False:
        m_prime = bytes.fromhex(test["message"])

    elif interface == "internal" and external_mu is True:
        return {"tcId": test["tcId"], "skipped": True,
                "reason": "mu-based internal signing not implemented"}

    elif interface == "external" and pre_hash == "pure":
        message = bytes.fromhex(test["message"])
        ctx = bytes.fromhex(test["context"])
        m_prime = build_message_representative(message, ctx)

    elif interface == "external" and pre_hash == "preHash":
        return {"tcId": test["tcId"], "skipped": True,
                "reason": "HashML-DSA (preHash) not implemented"}

    else:
        return {"tcId": test["tcId"], "skipped": True,
                "reason": f"unrecognized group shape: interface={interface}, "
                          f"preHash={pre_hash}, externalMu={external_mu}"}

    signature = internal.sign_internal(sk, m_prime, rnd)

    checks = {"signature": signature.hex().lower() == exp["signature"].lower()}
    passed = all(checks.values())

    return {
        "tcId": test["tcId"],
        "passed": passed,
        "checks": checks,
        "expected": {"signature": exp["signature"]},
        "actual": {"signature": signature.hex()},
    }


def describe_mismatch(expected_hex: str, actual_hex: str) -> str:
    """Produce a short, human-readable description of why two hex strings
    differ, instead of dumping both in full. Specifically checks for the
    common 'fields concatenated in the wrong order' bug, where actual is
    just expected rotated by a fixed number of bytes."""
    expected_hex = expected_hex.lower()
    actual_hex = actual_hex.lower()

    if len(expected_hex) != len(actual_hex):
        return (f"LENGTH MISMATCH: expected {len(expected_hex)//2} bytes, "
                f"got {len(actual_hex)//2} bytes")

    # check for a byte-rotation: actual == expected[k:] + expected[:k]
    # (2 hex chars per byte, so shift in steps of 2)
    for k in range(2, len(expected_hex), 2):
        if actual_hex == expected_hex[k:] + expected_hex[:k]:
            return (f"ROTATED by {k // 2} bytes -- looks like a field-order "
                     f"bug in your signature concatenation (fields swapped)")

    # otherwise just report the first differing byte
    for i in range(0, len(expected_hex), 2):
        if expected_hex[i:i+2] != actual_hex[i:i+2]:
            return (f"first mismatch at byte {i // 2}/{len(expected_hex)//2}: "
                     f"expected {expected_hex[i:i+2]}, got {actual_hex[i:i+2]}")

    return "unknown mismatch"  # shouldn't reach here if strings truly differ


def print_report(vector_type, parameter_set, scored, skipped):
    n_pass = sum(r.get("passed", False) for r in scored)
    n_fail = len(scored) - n_pass

    print("=" * 60)
    print(f"ML-DSA {vector_type} -- {parameter_set}")
    print("=" * 60)
    print(f"  passed : {n_pass}")
    print(f"  failed : {n_fail}")
    print(f"  skipped: {len(skipped)}")
    print("=" * 60)

    failures = [r for r in scored if not r.get("passed")]
    if failures:
        print(f"\n{len(failures)} FAILURES:\n")
        for r in failures:
            print(f"  tgId={r['tgId']} tcId={r['tcId']}")
            if "error" in r:
                print(f"    EXCEPTION: {r['error']}")
                continue
            for field in r.get("expected", {}):
                exp_val = r["expected"][field]
                act_val = r["actual"][field]
                if exp_val.lower() == act_val.lower():
                    continue
                print(f"    {field}: {describe_mismatch(exp_val, act_val)}")
        print()

    if skipped:
        seen_reasons = {}
        for r in skipped:
            seen_reasons.setdefault(r["reason"], 0)
            seen_reasons[r["reason"]] += 1
        print(f"{len(skipped)} SKIPPED (grouped by reason):")
        for reason, count in seen_reasons.items():
            print(f"  [{count}x] {reason}")
        print()

    if not failures and not skipped:
        print("\nAll test cases passed.\n")


def iter_relevant_groups(prompt):
    for group in prompt["testGroups"]:
        if group.get("parameterSet") != PARAMETER_SET:
            continue
        yield group


def main():
    prompt = load_json(PROMPT_FILE)
    expected = load_json(EXPECTED_FILE)
    expected_lookup = build_expected_lookup(expected)

    results = []
    for group in iter_relevant_groups(prompt):
        tg_id = group["tgId"]
        for test in group["tests"]:
            exp = expected_lookup[(tg_id, test["tcId"])]
            try:
                result = run_siggen_case(test, exp, group)
            except Exception as e:
                result = {"tcId": test["tcId"], "passed": False, "error": str(e)}
            result["tgId"] = tg_id
            results.append(result)

    skipped = [r for r in results if r.get("skipped")]
    scored = [r for r in results if not r.get("skipped")]
    print_report("siggen", PARAMETER_SET, scored, skipped)


if __name__ == "__main__":
    main()