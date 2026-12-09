"""Verify configurable HTTPS contracts. Results contain only numerical check IDs."""
import base64
import concurrent.futures
import http.client
import json
import ssl
from urllib.parse import urlsplit


def probe(check):
    url = urlsplit(check["url"])
    if url.scheme != "https" or not url.hostname or url.username or url.password:
        raise ValueError("Invalid probe configuration")
    connection = http.client.HTTPSConnection(url.hostname, timeout=12, context=ssl.create_default_context())
    try:
        headers = {"Accept-Encoding": "identity", "User-Agent": "AvailabilityCheck/1"}
        headers.update(check.get("headers", {}))
        connection.request(check.get("method", "GET"), url.path + ("?" + url.query if url.query else ""),
                           body=check.get("body"), headers=headers)
        response = connection.getresponse()
        if response.status != check["status"]:
            return False
        for key, value in check.get("equals", {}).items():
            if response.getheader(key) != value:
                return False
        for key, value in check.get("contains", {}).items():
            if value.lower() not in response.getheader(key, "").lower():
                return False
        if "redirect" in check:
            dest = urlsplit(response.getheader("Location", ""))
            if dest.hostname not in (None, url.hostname) or not any(dest.path.startswith(p) for p in check["redirect"]):
                return False
        if "signature" in check:
            sig = bytes.fromhex(check["signature"])
            return response.read(len(sig)) == sig
        if "text" in check:
            return check["text"].encode() in response.read(3_000_000)
        if "json" in check:
            data = json.loads(response.read(1_000_000))
            for key, value in check["json"].items():
                if value not in str(data.get(key, "")):
                    return False
        if "envelope" in check:
            data = json.loads(response.read(1_000_000))
            rules = check["envelope"]
            payload = json.loads(base64.b64decode(data[rules["body"]], validate=True))
            return (bool(base64.b64decode(data[rules["sig"]], validate=True))
                    and all(payload.get(k) == v for k, v in rules["fields"].items())
                    and isinstance(payload.get(rules["array"]), list))
        return True
    except Exception:
        return False
    finally:
        connection.close()


def sample(checks):
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        return [i for i, ok in enumerate(pool.map(probe, checks)) if not ok]
