"""One anonymous measurement for the external clock. Never log target data."""
import hashlib
import hmac
import json
import os
import time

from probe import sample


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
    failed = sample(checks)
    print("AVAILABILITY_RECEIPT " + json.dumps(receipt(checks, key, run, attempt, measured, failed), separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("No usable measurement.")
