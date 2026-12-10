"""Measure public HTTPS contracts. Only bounded codes leave the measuring process."""
import base64
import binascii
import concurrent.futures
import http.client
import json
import socket
import ssl
from urllib.parse import urlsplit


def matches(response, check, hostname):
    for key, value in check.get("equals", {}).items():
        if response.getheader(key) != value:
            return 10
    for key, value in check.get("contains", {}).items():
        if value.lower() not in response.getheader(key, "").lower():
            return 10
    if "redirect" in check:
        dest = urlsplit(response.getheader("Location", ""))
        if dest.hostname not in (None, hostname) or not any(dest.path.startswith(p) for p in check["redirect"]):
            return 11
    if "signature" in check:
        signature = bytes.fromhex(check["signature"])
        return 0 if response.read(len(signature)) == signature else 12
    if "text" in check:
        return 0 if check["text"].encode() in response.read(3_000_000) else 12
    if "json" in check:
        data = json.loads(response.read(1_000_000))
        return 0 if isinstance(data, dict) and all(v in str(data.get(k, "")) for k, v in check["json"].items()) else 12
    if "envelope" in check:
        data = json.loads(response.read(1_000_000))
        rules = check["envelope"]
        payload = json.loads(base64.b64decode(data[rules["body"]], validate=True))
        ok = (bool(base64.b64decode(data[rules["sig"]], validate=True))
              and all(payload.get(k) == v for k, v in rules["fields"].items())
              and isinstance(payload.get(rules["array"]), list))
        return 0 if ok else 12
    return 0


def measure(check):
    url = urlsplit(check["url"])
    if url.scheme != "https" or not url.hostname or url.username or url.password:
        raise ValueError("Invalid probe configuration")
    connection = http.client.HTTPSConnection(url.hostname, timeout=12, context=ssl.create_default_context())
    status = 0
    phase = 13
    try:
        # Distinguish a connect timeout from a timeout waiting for the HTTP reply.
        connection.connect()
        phase = 14
        headers = {"Accept-Encoding": "identity", "User-Agent": "AvailabilityCheck/1"}
        headers.update(check.get("headers", {}))
        connection.request(check.get("method", "GET"), url.path + ("?" + url.query if url.query else ""),
                           body=check.get("body"), headers=headers)
        response = connection.getresponse()
        status = response.status
        reason = 9 if status != check["status"] else matches(response, check, url.hostname)
    except socket.gaierror:
        reason = 1
    except ssl.SSLCertVerificationError:
        reason = 2
    except ssl.SSLError as error:
        reason = 3 if error.reason == "TLSV1_ALERT_INTERNAL_ERROR" else 4
    except TimeoutError:
        reason = phase
    except ConnectionRefusedError:
        reason = 5
    except ConnectionResetError:
        reason = 6
    except (http.client.HTTPException, EOFError):
        reason = 7
    except OSError:
        reason = 8
    except (ValueError, KeyError, TypeError, binascii.Error):
        reason = 12
    finally:
        connection.close()
    return (reason << 10 | status) if reason else 0


def sample_details(checks):
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        return list(pool.map(measure, checks))


def probe(check):
    return not measure(check)


def sample(checks):
    return [i for i, code in enumerate(sample_details(checks)) if code]
