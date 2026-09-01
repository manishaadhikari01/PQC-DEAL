import json
import traceback
from pathlib import Path
from ml_dsa.ml_dsa import ML_DSA_INTERNAL

internal = ML_DSA_INTERNAL()
BASE_DIR = Path(__file__).resolve().parent

PROMPT_FILE = BASE_DIR / "prompt_sigver.json"
EXPECTED_FILE = BASE_DIR / "expectedResults_sigver.json"
PARAMETER_SET = "ML-DSA-44"


def load_json(path):
    with open(path) as f:
        return json.load(f)


def build_expected_lookup(expected):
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


def run_sigver_case(test, exp, group):
    """
    Run one sigVer (input, expected) pair through verify_internal(pk, M', signature).

    Only two group shapes are handled:
      - signatureInterface == "internal" and externalMu == False:
            test["message"] IS the message representative M' already.
      - signatureInterface == "external" and preHash == "pure":
            build M' ourselves from test["message"] + test["context"].

    Everything else (mu-based internal verification, HashML-DSA/preHash
    external verification) is returned as skipped.
    """
    interface = group["signatureInterface"]
    pre_hash = group.get("preHash")
    external_mu = group.get("externalMu")

    pk = bytes.fromhex(test["pk"])
    signature = bytes.fromhex(test["signature"])

    if interface == "internal" and external_mu is False:
        m_prime = bytes.fromhex(test["message"])

    elif interface == "internal" and external_mu is True:
        return {"tcId": test["tcId"], "skipped": True,
                "reason": "mu-based internal verification not implemented"}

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

    is_valid = internal.verify_internal(pk, m_prime, signature)

    expected_valid = exp["testPassed"]
    passed = is_valid == expected_valid

    return {
        "tcId": test["tcId"],
        "passed": passed,
        "expected_valid": expected_valid,
        "actual_valid": is_valid,
        "reason": exp.get("reason"),  # some sigVer vectors include *why* a
                                       # case should fail (tampered sig, etc.)
    }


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
                if r.get("traceback"):
                    print("    --- traceback ---")
                    for line in r["traceback"].splitlines():
                        print(f"    {line}")
                    print("    -----------------")
                continue
            print(f"    expected valid={r['expected_valid']}, "
                  f"got valid={r['actual_valid']}"
                  + (f"  (vector reason: {r['reason']})" if r.get("reason") else ""))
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
                result = run_sigver_case(test, exp, group)
            except Exception as e:
                result = {"tcId": test["tcId"], "passed": False,
                           "error": str(e), "traceback": traceback.format_exc()}
            result["tgId"] = tg_id
            results.append(result)

    skipped = [r for r in results if r.get("skipped")]
    scored = [r for r in results if not r.get("skipped")]
    print_report("sigver", PARAMETER_SET, scored, skipped)


if __name__ == "__main__":
    main()