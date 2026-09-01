import json
from pathlib import Path
from ml_dsa.ml_dsa import ML_DSA_INTERNAL

internal = ML_DSA_INTERNAL()
BASE_DIR = Path(__file__).resolve().parent

PROMPT_FILE = BASE_DIR / "prompt_keygen.json"
EXPECTED_FILE = BASE_DIR / "expectedResults_keygen.json"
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


def run_keygen_case(test, exp):
    """
    Run one keyGen (input, expected) pair through your implementation.
    Returns a dict describing pass/fail plus enough detail to debug failures.
    """

    # ---- 1. Pull the input hex field(s) out of `test` ----
    # NOTE: not yet confirmed against your actual prompt_keygen.json.
    # Print `test.keys()` once (see the inspect snippet below) to verify the
    # field is really called "seed" and not something else.
    seed = bytes.fromhex(test["seed"])

    # ---- 2. Call YOUR function here ----
    pk, sk = internal.keygen_internal(seed)

    # ---- 3. Compare against expected output, hex-normalized ----
    checks = {
        "pk": pk.hex().lower() == exp["pk"].lower(),
        "sk": sk.hex().lower() == exp["sk"].lower(),
    }
    passed = all(checks.values())

    return {
        "tcId": test["tcId"],
        "passed": passed,
        "checks": checks,
        "expected": {"pk": exp["pk"], "sk": exp["sk"]},
        "actual": {"pk": pk.hex(), "sk": sk.hex()},
    }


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
                result = run_keygen_case(test, exp)
            except Exception as e:
                result = {"tcId": test["tcId"], "passed": False, "error": str(e)}
            result["tgId"] = tg_id
            results.append(result)

    n_pass = sum(r.get("passed", False) for r in results)
    print(f"\n{n_pass}/{len(results)} test cases passed ({PARAMETER_SET}, keygen)\n")

    failures = [r for r in results if not r.get("passed")]
    if failures:
        print(f"{len(failures)} failures:")
        for r in failures:
            print(r)
    else:
        print("All test cases passed.")


if __name__ == "__main__":
    main()