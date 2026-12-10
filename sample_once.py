"""One anonymous measurement for the external clock. Never log target data."""
import hashlib
import hmac
import json
import os
import time

from probe import sample_details


def opaque(key, label):
    return hmac.new(key, label.encode(), hashlib.sha256).hexdigest()


def receipt(checks, key, run, attempt, measured, failed):
    canonical = json.dumps(checks, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    scope = f"result/{run}/{attempt}/"
    return {
        "version": 1, "run": run, "attempt": attempt, "at": measured,
        "count": len(checks), "inventory": opaque(key, "inventory/" + canonical),
        "failed": [opaque(key, scope + str(index)) for index in failed],
    }


def main():
    key = bytes.fromhex(os.environ["RECEIPT_KEY"])
    checks = json.loads(os.environ["CHECK_RULES"])
    if len(key) != 32 or not isinstance(checks, list) or not checks:
        raise ValueError("configuration")
    run, attempt = os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"]
    measured = int(time.time())
    details = sample_details(checks)
    failed = [i for i, code in enumerate(details) if code]
    result = receipt(checks, key, run, attempt, measured, failed)
    # Keep the original receipt readable. The keyed masks conceal the diagnostic
    # codes and the separate MAC binds the entire measurement to this run.
    result["codes"] = [details[i] ^ int(opaque(key, f"diag/{run}/{attempt}/{i}")[:4], 16) for i in failed]
    fields = [run, attempt, measured, result["count"], result["inventory"], result["failed"], result["codes"]]
    result["mac"] = opaque(key, "receipt/2/" + json.dumps(fields, separators=(",", ":")))
    print("AVAILABILITY_RECEIPT " + json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("No usable measurement.")
