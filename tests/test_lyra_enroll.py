# SPDX-License-Identifier: GPL-3.0-only
import importlib.util
import contextlib
import io
from datetime import datetime, timedelta, timezone
from email.message import Message
import json
from pathlib import Path
import stat
import ssl
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

spec = importlib.util.spec_from_file_location(
    "lyra_enroll", Path(__file__).resolve().parents[1] / "Sources/lyra_enroll.py")
lyra = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lyra)


def pem_certificate(subject, key, issuer, signer):
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
            .public_key(key).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1))
            .sign(signer, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM)


class EnrollmentTests(unittest.TestCase):
    def test_tls_uses_packaged_ca_and_checks_hostnames(self):
        with patch.dict("os.environ", {"SSL_CERT_FILE": "/unavailable/cert.pem",
                                       "SSL_CERT_DIR": "/unavailable/certs"}):
            context = lyra.tls_context()
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertGreater(context.cert_store_stats()["x509_ca"], 0)

    def test_authorize_with_approved_grant(self):
        account = {"code": 0, "loginUrl": "https://account.xiaomi.com/qr",
                   "lp": "https://test.account.xiaomi.com/poll", "timeout": 60}
        grant = {"code": 0, "location": "https://sts-idm.api.io.mi.com/sts?x=1",
                 "nonce": 2**64 - 1, "ssecurity": "YWJj", "userId": 123, "cUserId": "synthetic"}
        headers = Message()
        headers.add_header("Set-Cookie", "serviceToken=synthetic-token; Secure")
        shown = []
        with patch.object(lyra, "exchange", side_effect=[
            (json.dumps(account).encode(), None), (json.dumps(grant).encode(), None), (b"", headers)
        ]) as exchange:
            self.assertEqual(lyra.authorize(shown.append), ("123", b"abc", ("synthetic-token", "synthetic")))
        self.assertEqual(shown, [account["loginUrl"]])
        self.assertIn("&clientSign=", exchange.call_args.args[0])

    def test_denied_and_unrelated_endpoint(self):
        with self.assertRaisesRegex(lyra.EnrollmentError, "70036"):
            lyra.response(b'&&&START&&&{"code":70036,"message":"discard"}')
        for url in ("https://account.xiaomi.com.example.org", "http://account.xiaomi.com",
                    "https://example.org@account.xiaomi.com", "https://account.xiaomi.com:444"):
            with self.assertRaises(lyra.EnrollmentError):
                lyra.checked_url(url, "account.xiaomi.com", subdomains=True)

    def test_app_reports_only_numeric_rejection_code(self):
        out = io.StringIO()
        with patch.object(lyra, "request_identity",
                          side_effect=lyra.EnrollmentError("Xiaomi returned code 70036")), \
             contextlib.redirect_stdout(out):
            lyra.app_worker()
        self.assertEqual(json.loads(out.getvalue()), {"state": "failed", "code": 70036})
        out = io.StringIO()
        with patch.object(lyra, "request_identity",
                          side_effect=RuntimeError("private details")), contextlib.redirect_stdout(out):
            lyra.app_worker()
        self.assertEqual(json.loads(out.getvalue()), {"state": "failed"})

    def test_authenticated_certificate_response_required(self):
        def fake_api(_url, *, body, headers):
            import base64
            import hashlib
            form = parse_qs(body.decode())
            key = hashlib.sha256(b"abc" + base64.b64decode(form["_nonce"][0])).digest()
            iv = b"c" * 12
            self.assertIn("Cookie", headers)
            return lyra.b64(iv + AESGCM(key).encrypt(
                iv, b'{"code":0,"result":{"cert":"synthetic"}}', None)).encode(), None

        session = ("123", b"abc", ("test", "test"))
        with patch.object(lyra, "exchange", side_effect=fake_api):
            self.assertEqual(lyra.certificate(session, "lv2Cert", {}), b"synthetic")
        with patch.object(lyra, "exchange", return_value=(b'{"code":0}', None)):
            with self.assertRaisesRegex(lyra.EnrollmentError, "not authenticated"):
                lyra.certificate(session, "lv2Cert", {})

    def test_enroll_requires_matching_cert_and_saves_private_files(self):
        signer = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Synthetic account")])
        ca = pem_certificate(ca_name, signer.public_key(), ca_name, signer)

        def fake_api(_session, endpoint, body):
            if endpoint == "lv2Cert":
                return ca
            self.assertEqual(body["deviceType"], 14)
            csr = x509.load_pem_x509_csr(body["csr"].encode())
            self.assertTrue(csr.is_signature_valid)
            return pem_certificate(csr.subject, csr.public_key(), ca_name, signer)

        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "identity"
            with patch.object(lyra, "authorize", return_value=("123", b"", ())), \
                 patch.object(lyra, "certificate", side_effect=fake_api):
                lyra.enroll(output, None)
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
            self.assertEqual({p.name for p in output.iterdir()},
                             {"account.pem", "device-cert.pem", "device-key.pem", "device.json"})
            self.assertTrue(all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in output.iterdir()))
            key, _, csr = lyra.new_identity("123")
            signer2 = ec.generate_private_key(ec.SECP256R1())
            invalid = pem_certificate(csr.subject, key.public_key(), ca_name, signer2)
            with self.assertRaises(InvalidSignature):
                lyra.validate_certificates(ca, invalid, csr)
            wrong_key = pem_certificate(csr.subject, signer2.public_key(), ca_name, signer)
            with self.assertRaisesRegex(lyra.EnrollmentError, "does not match"):
                lyra.validate_certificates(ca, wrong_key, csr)


if __name__ == "__main__":
    unittest.main()
