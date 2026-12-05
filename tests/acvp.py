"""Run NIST ACVP ML-KEM vectors, or trim them into tests/vectors.json.

Get the official vectors (two folders) from
https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files
  ML-KEM-keyGen-FIPS203/internalProjection.json
  ML-KEM-encapDecap-FIPS203/internalProjection.json

    python3 tests/acvp.py run  <ACVP json-files dir>
    python3 tests/acvp.py trim <ACVP json-files dir> tests/vectors.json
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import mlkem  # noqa: E402

KEYGEN = "ML-KEM-keyGen-FIPS203/internalProjection.json"
ENCDEC = "ML-KEM-encapDecap-FIPS203/internalProjection.json"


def load(root):
    with open(os.path.join(root, KEYGEN)) as f:
        kg = json.load(f)["testGroups"]
    with open(os.path.join(root, ENCDEC)) as f:
        ed = json.load(f)["testGroups"]
    return kg, ed


def b(x):
    return bytes.fromhex(x)


def check_case(p, fn, t):
    """Return True if the implementation matches one ACVP test case."""
    if fn == "keyGen":
        ek, dk = p.keygen_internal(b(t["d"]), b(t["z"]))
        return ek == b(t["ek"]) and dk == b(t["dk"])
    if fn == "encapsulation":
        k, c = p.encaps_internal(b(t["ek"]), b(t["m"]))
        return k == b(t["k"]) and c == b(t["c"])
    if fn == "decapsulation":
        return p.decaps(b(t["dk"]), b(t["c"])) == b(t["k"])
    if fn == "encapsulationKeyCheck":
        return p.check_ek(b(t["ek"])) == t["testPassed"]
    if fn == "decapsulationKeyCheck":
        return p.check_dk(b(t["dk"])) == t["testPassed"]
    raise ValueError(fn)


def cases(root):
    kg, ed = load(root)
    for g in kg:
        for t in g["tests"]:
            yield g["parameterSet"], "keyGen", t
    for g in ed:
        for t in g["tests"]:
            yield g["parameterSet"], g["function"], t


def run(root):
    total = failed = 0
    for ps, fn, t in cases(root):
        total += 1
        if not check_case(mlkem.PARAMS[ps], fn, t):
            failed += 1
            print(f"FAIL {ps} {fn} tcId={t['tcId']}")
    print(f"{total - failed}/{total} ACVP cases passed")
    return failed == 0


def trim(root, out):
    """Keep every keyGen case (as SHA-256 digests of ek/dk) and a few full cases of each other kind."""
    keep = {"encapsulation": 1, "encapsulationKeyCheck": 1, "decapsulationKeyCheck": 1}
    seen, rows = {}, []
    for ps, fn, t in cases(root):
        if fn == "keyGen":
            rows.append({"set": ps, "fn": fn, "tcId": t["tcId"], "d": t["d"], "z": t["z"],
                         "ek_sha256": hashlib.sha256(b(t["ek"])).hexdigest(),
                         "dk_sha256": hashlib.sha256(b(t["dk"])).hexdigest()})
            continue
        # decapsulation: one valid and one rejected case per set; key checks: one failing case per set
        tag = (ps, fn, t.get("testPassed"))
        limit = 1 if fn == "decapsulation" else keep[fn]
        if fn.endswith("KeyCheck") and t["testPassed"]:
            continue
        if seen.get(tag, 0) >= limit:
            continue
        seen[tag] = seen.get(tag, 0) + 1
        row = {"set": ps, "fn": fn, "tcId": t["tcId"]}
        for f in ("ek", "dk", "c", "k", "m", "testPassed"):
            if f in t and not (fn == "encapsulation" and f == "dk") \
                    and not (fn == "decapsulation" and f == "ek") \
                    and not (fn == "encapsulationKeyCheck" and f == "dk") \
                    and not (fn == "decapsulationKeyCheck" and f == "ek"):
                row[f] = t[f]
        rows.append(row)
    with open(out, "w") as f:
        json.dump({"source": "NIST ACVP-Server gen-val/json-files, ML-KEM FIPS203 internalProjection.json",
                   "cases": rows}, f, separators=(",", ":"))
    print(f"wrote {len(rows)} cases to {out}")


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "run":
        sys.exit(0 if run(sys.argv[2]) else 1)
    if len(sys.argv) == 4 and sys.argv[1] == "trim":
        trim(sys.argv[2], sys.argv[3])
        sys.exit(0)
    print(__doc__)
    sys.exit(2)
