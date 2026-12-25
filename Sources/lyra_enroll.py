#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Enroll this Mac using a Xiaomi QR approval and save a local Lyra identity."""
import argparse
import base64
from datetime import datetime, timezone
import hashlib
from http.cookies import SimpleCookie
import json
import math
import os
from pathlib import Path
import re
import ssl
import sys
import tempfile
import time
from urllib import error, parse, request
import webbrowser

import certifi
from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID

LOGIN = "https://account.xiaomi.com/longPolling/loginUrl?sid=miconnect&_json=true"
# Request format reference: https://github.com/mnhkahn/mi-clip/blob/main/src/account.rs
STS_HOST = "sts-idm.api.io.mi.com"
API_HOST = "idm.api.io.mi.com"
PREFIX = "/appgateway/miot/miconnect_server/MiconnectService/common/"
DEVICE_TYPE = 14


class EnrollmentError(ValueError):
    pass


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def checked_url(url, host, *, subdomains=False, path=None):
    value = parse.urlsplit(url)
    if not (value.scheme == "https" and value.hostname and
            (value.hostname == host or subdomains and value.hostname.endswith("." + host))
            and value.username is None and value.password is None
            and value.port in (None, 443) and not value.fragment
            and (path is None or value.path == path)):
        raise EnrollmentError("unexpected Xiaomi endpoint")
    return value


def tls_context():
    # A frozen engine cannot read Homebrew's CA store from the app sandbox.
    # Keep both chain verification and hostname verification enabled.
    return ssl.create_default_context(cafile=certifi.where())


def exchange(url, *, body=None, headers=None, timeout=20):
    try:
        req = request.Request(url, data=body, headers={"User-Agent": "anDrop-Lyra-Enroll/1", **(headers or {})})
        https = request.HTTPSHandler(context=tls_context())
        with request.build_opener(NoRedirect(), https).open(req, timeout=timeout) as reply:
            data = reply.read(1024 * 1024 + 1)
            if len(data) > 1024 * 1024:
                raise EnrollmentError("response exceeds 1 MiB")
            return data, reply.headers
    except error.HTTPError as exc:
        exc.close()
        raise EnrollmentError(f"HTTP {exc.code}") from None
    except error.URLError as exc:
        if isinstance(exc.reason, ssl.SSLError):
            raise EnrollmentError("tls_error") from None
        raise EnrollmentError("network_error") from None
    except ssl.SSLError:
        raise EnrollmentError("tls_error") from None
    except (TimeoutError, OSError):
        raise EnrollmentError("network_error") from None


def response(raw):
    try:
        result = json.loads(raw.removeprefix(b"&&&START&&&").strip())
    except (ValueError, UnicodeError):
        raise EnrollmentError("invalid JSON response") from None
    if not isinstance(result, dict) or type(result.get("code")) is not int:
        raise EnrollmentError("missing Xiaomi response code")
    if result["code"] != 0:
        raise EnrollmentError(f"Xiaomi returned code {result['code']}")
    return result


def string(row, name):
    value = row.get(name)
    if not isinstance(value, str) or not value:
        raise EnrollmentError(f"missing field {name}")
    return value


def decimal(row, name):
    value = row.get(name)
    if type(value) is int:
        value = str(value)
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]+", value):
        raise EnrollmentError(f"invalid field {name}")
    return value


def b64(data):
    return base64.b64encode(data).decode("ascii")


def url64(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def authorize(show_qr, progress=print):
    progress("request_qr")
    qr = response(exchange(LOGIN)[0])
    login = checked_url(string(qr, "loginUrl"), "account.xiaomi.com", subdomains=True)
    poll = checked_url(string(qr, "lp"), "account.xiaomi.com", subdomains=True)
    ttl = qr.get("timeout", 300)
    ttl = min(300, max(1, ttl)) if type(ttl) in (int, float) and math.isfinite(ttl) else 300
    expires = time.monotonic() + ttl
    show_qr(login.geturl())
    progress("waiting")
    timeout = min(50, expires - time.monotonic())
    if timeout <= 0:
        raise EnrollmentError("QR authorization expired")
    grant = response(exchange(poll.geturl(), timeout=timeout)[0])

    progress("authorized")
    sts = checked_url(string(grant, "location"), STS_HOST, path="/sts")
    security = string(grant, "ssecurity")
    nonce = decimal(grant, "nonce")
    sign = b64(hashlib.sha1(f"nonce={nonce}&{security}".encode()).digest())
    query = sts.query + ("&" if sts.query else "") + parse.urlencode({"clientSign": sign})
    _, headers = exchange(sts._replace(query=query).geturl())
    token = SimpleCookie()
    for header in headers.get_all("Set-Cookie", []):
        token.load(header)
    service_token = token.get("serviceToken")
    if not service_token:
        raise EnrollmentError("Xiaomi did not issue a service token")
    values = (service_token.value, string(grant, "cUserId"))
    if not all(re.fullmatch(r"[!-~]+", v) and not any(c in v for c in ';,"\\') for v in values):
        raise EnrollmentError("invalid service credential")
    return decimal(grant, "userId"), base64.b64decode(security, validate=True), values


def certificate(session, endpoint, body):
    _, security, (token, user_cookie) = session
    path = PREFIX + endpoint
    nonce = os.urandom(8) + (int(time.time()) // 60).to_bytes(4, "big")
    key = hashlib.sha256(security + nonce).digest()
    iv = os.urandom(12)
    plaintext = json.dumps(body, separators=(",", ":")).encode() + b"\n"
    data = b64(iv + AESGCM(key).encrypt(iv, plaintext, None))
    salt = url64(os.urandom(8))
    signature = b64(hashlib.sha256(f"POST&{path}&data={data}&rc4_hash__={salt}&{b64(key)}".encode()).digest())
    form = parse.urlencode({"_nonce": b64(nonce), "data": data, "rc4_hash__": salt, "signature": signature})
    raw, _ = exchange(f"https://{API_HOST}/app{path}", body=form.encode(), headers={
        "Content-Type": "application/x-www-form-urlencoded",
        "X-XIAOMI-PROTOCAL-FLAG": "PROTOCAL-HTTPS",
        "MIOT-ENCRYPT-ALGORITHM": "ENCRYPT-AES",
        "SHA-ALGORITHM": "HASH-SHA256",
        "Cookie": f"serviceToken={token}; cUserId={user_cookie}",
    })
    if raw.strip().startswith((b"{", b"&&&START&&&")):
        # Plain JSON is useful for reporting API errors. Never accept a certificate from it.
        response(raw)
        raise EnrollmentError("certificate response was not authenticated")
    sealed = base64.b64decode(raw.strip(), validate=True)
    try:
        raw = AESGCM(key).decrypt(sealed[:12], sealed[12:], None)
    except (InvalidTag, ValueError):
        raise EnrollmentError("certificate response authentication failed") from None
    result = response(raw).get("result")
    if not isinstance(result, dict):
        raise EnrollmentError("missing certificate result")
    return string(result, "cert").encode("ascii")


def new_identity(uid):
    key = ec.generate_private_key(ec.SECP256R1())
    did = url64(os.urandom(4))
    digest = url64(hashlib.sha256((did + uid).encode()).digest())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"lyra.{digest}.{did}.{DEVICE_TYPE}")])
    csr = x509.CertificateSigningRequestBuilder().subject_name(name).sign(key, hashes.SHA256())
    return key, did, csr


def validate_certificates(parent_pem, device_pem, csr):
    parent = x509.load_pem_x509_certificate(parent_pem)
    device = x509.load_pem_x509_certificate(device_pem)
    now = datetime.now(timezone.utc)
    if any(not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc for cert in (parent, device)):
        raise EnrollmentError("certificate is outside its validity period")
    device.verify_directly_issued_by(parent)
    if device.subject != csr.subject or device.public_key() != csr.public_key():
        raise EnrollmentError("issued certificate does not match this Mac's CSR")


def save(path, data):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
        out.write(data)


def request_identity(show_qr, progress):
    session = authorize(show_qr, progress)
    progress("account_certificate")
    parent = certificate(session, "lv2Cert", {})
    key, did, csr = new_identity(session[0])
    progress("device_certificate")
    device = certificate(session, "lyra/getCert", {
        "did": did, "deviceType": DEVICE_TYPE, "csr": csr.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        "uniDid": "", "preDid": "", "preUid": 0,
    })
    validate_certificates(parent, device, csr)
    expiry = min(cert.not_valid_after_utc for cert in x509.load_pem_x509_certificates(parent + b"\n" + device))
    return {
        "version": 1, "accountID": session[0], "did": did, "deviceType": DEVICE_TYPE,
        "expiresAt": int(expiry.timestamp()), "accountCertificate": parent.decode("ascii"),
        "deviceCertificate": device.decode("ascii"), "privateKey": key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()).decode("ascii"),
    }


def enroll(destination, show_qr):
    identity = request_identity(show_qr, lambda phase: print(phase, flush=True))
    destination.mkdir(mode=0o700)
    save(destination / "account.pem", identity["accountCertificate"].encode("ascii"))
    save(destination / "device-cert.pem", identity["deviceCertificate"].encode("ascii"))
    save(destination / "device-key.pem", identity["privateKey"].encode("ascii"))
    save(destination / "device.json", json.dumps({"did": identity["did"], "deviceType": DEVICE_TYPE}).encode() + b"\n")


def app_worker():
    """Private stdout pipe to the Swift host. Never log the QR, account ID or key."""
    def emit(state, **data):
        print(json.dumps({"state": state, **data}), flush=True)

    try:
        identity = request_identity(lambda url: emit("qr", url=url), lambda phase: emit(phase))
        emit("complete", identity=identity)
    except EnrollmentError as exc:
        match = re.fullmatch(r"Xiaomi returned code ([0-9]+)", str(exc))
        if match:
            emit("failed", code=int(match[1]))
        elif str(exc) in {"tls_error", "network_error"}:
            emit("failed", reason=str(exc))
        else:
            emit("failed")
    except Exception:
        emit("failed")



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new private directory for the validated identity")
    args = parser.parse_args()
    output = args.output.expanduser().absolute()
    if output.exists() or output.is_symlink() or not output.parent.is_dir():
        parser.error("output must be a new directory under an existing parent")
    try:
        import qrcode
        from qrcode.image.svg import SvgPathImage
    except ImportError:
        parser.exit(1, "Install the QR dependency in the build environment: python -m pip install qrcode\n")
    try:
        with tempfile.TemporaryDirectory(prefix="androp-lyra-qr-") as temp:
            def show(url):
                qr_path = Path(temp) / "authorize.svg"
                save(qr_path, qrcode.make(url, image_factory=SvgPathImage).to_string())
                if not webbrowser.open(qr_path.as_uri()):
                    print(f"Open this local QR image: {qr_path}", flush=True)
            enroll(output, show)
    except EnrollmentError as exc:
        parser.exit(1, f"Enrollment stopped: {exc}\n")
    except KeyboardInterrupt:
        parser.exit(130, "\nEnrollment cancelled.\n")
    except Exception:
        parser.exit(1, "Enrollment stopped because a response or local file could not be validated.\n")
    print(f"Validated certificates and local device key saved to {output}")


if __name__ == "__main__":
    main()
