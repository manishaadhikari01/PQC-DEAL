import json
from pathlib import Path
from ml_kem.ml_kem import ML_KEM_INTERNAL

internal = ML_KEM_INTERNAL()
BASE_DIR = Path(__file__).resolve().parent
val = int(input("Choose algorithm to test- \n1.KEYGEN \n2.ENCAPS \n3.DECAPS"))
VECTOR_TYPE = "keygen" if val == 1 else "encaps" if val == 2 else "decaps"

# keygen has its own dedicated prompt/expected files, but encaps and decaps
# vectors both live in the same merged encapDecap file, split by test group.
if VECTOR_TYPE == "keygen":
    PROMPT_FILE = BASE_DIR / "prompt_keygen.json"
    EXPECTED_FILE = BASE_DIR / "expectedResults_keygen.json"
else:
    PROMPT_FILE = BASE_DIR / "prompt_encapdecap.json"
    EXPECTED_FILE = BASE_DIR / "expectedResults_encapdecap.json"

PARAMETER_SET = "ML-KEM-768"

# maps VECTOR_TYPE -> the value of a test group's "function" field
FUNCTION_BY_VECTOR_TYPE = {
    "encaps": "encapsulation",
    "decaps": "decapsulation",
}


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
    d = bytes.fromhex(test["d"])
    z = bytes.fromhex(test["z"])

    ek, dk = internal.keygen_internal(d, z)

    checks = {
        "ek": ek.hex().lower() == exp["ek"].lower(),
        "dk": dk.hex().lower() == exp["dk"].lower(),
    }
    passed = all(checks.values())

    return {
        "tcId": test["tcId"],
        "passed": passed,
        "checks": checks,
        "expected": {k: exp[k] for k in ("ek", "dk")},
        "actual": {"ek": ek.hex(), "dk": dk.hex()},
    }


def run_encaps_case(test, exp):
    ek = bytes.fromhex(test["ek"])
    m = bytes.fromhex(test["m"])

    # NOTE: confirm the actual method name/return order on ML_KEM_INTERNAL --
    # this assumes encaps_internal(ek, m) -> (K, c), matching FIPS 203's
    # ML-KEM.Encaps signature. Swap the tuple order below if yours returns
    # (c, K) instead.
    k, c = internal.encaps_internal(ek, m)

    checks = {
        "c": c.hex().lower() == exp["c"].lower(),
        "k": k.hex().lower() == exp["k"].lower(),
    }
    passed = all(checks.values())

    return {
        "tcId": test["tcId"],
        "passed": passed,
        "checks": checks,
        "expected": {key: exp[key] for key in ("c", "k")},
        "actual": {"c": c.hex(), "k": k.hex()},
    }


def run_decaps_case(test, exp):
    dk = bytes.fromhex(test["dk"])
    c = bytes.fromhex(test["c"])

    # NOTE: confirm the actual method name on ML_KEM_INTERNAL --
    # this assumes decaps_internal(dk, c) -> K.
    k = internal.decaps_internal(dk, c)

    checks = {
        "k": k.hex().lower() == exp["k"].lower(),
    }
    passed = all(checks.values())

    return {
        "tcId": test["tcId"],
        "passed": passed,
        "checks": checks,
        "expected": {"k": exp["k"]},
        "actual": {"k": k.hex()},
    }


RUN_CASE_BY_VECTOR_TYPE = {
    "keygen": run_keygen_case,
    "encaps": run_encaps_case,
    "decaps": run_decaps_case,
}


def iter_relevant_groups(prompt):
    """Yield test groups matching PARAMETER_SET and, for encaps/decaps,
    the correct 'function' value."""
    wanted_function = FUNCTION_BY_VECTOR_TYPE.get(VECTOR_TYPE)
    for group in prompt["testGroups"]:
        if group.get("parameterSet") != PARAMETER_SET:
            continue
        if wanted_function is not None and group.get("function") != wanted_function:
            continue
        yield group


def main():
    prompt = load_json(PROMPT_FILE)
    expected = load_json(EXPECTED_FILE)
    expected_lookup = build_expected_lookup(expected)
    run_case = RUN_CASE_BY_VECTOR_TYPE[VECTOR_TYPE]

    results = []
    for group in iter_relevant_groups(prompt):
        tg_id = group["tgId"]
        for test in group["tests"]:
            exp = expected_lookup[(tg_id, test["tcId"])]
            try:
                result = run_case(test, exp)
            except Exception as e:
                result = {"tcId": test["tcId"], "passed": False, "error": str(e)}
            result["tgId"] = tg_id
            results.append(result)

    n_pass = sum(r["passed"] for r in results)
    print(f"\n{n_pass}/{len(results)} test cases passed ({PARAMETER_SET}, {VECTOR_TYPE})\n")

    failures = [r for r in results if not r["passed"]]
    if failures:
        print(f"{len(failures)} failures:")
        for r in failures:
            print(r)
    else:
        print("All test cases passed.")


if __name__ == "__main__":
    main()