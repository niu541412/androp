# SPDX-License-Identifier: GPL-3.0-only
from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'Sources'))

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID

from lyra_control import ProtocolError, envelope, fields, message, unpack
from lyra_trusted import (PHONE_PACKAGE, SALT, VerifiedPeer, account_hash, authenticate,
                          check_file_support, inside, opened, peer_identity, sealed)


def key():
    return ec.generate_private_key(ec.SECP256R1())


def pub(private):
    return private.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def issue(cn, signing, leaf=None, *, end=1):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Local synthetic CA')])
    now = datetime.now(timezone.utc)
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).serial_number(x509.random_serial_number())
            .public_key((leaf or signing).public_key()).not_valid_before(now - timedelta(days=2))
            .not_valid_after(now + timedelta(days=end)).sign(signing, hashes.SHA256()))


class TrustTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.ca, self.device, self.transient = key(), key(), key()
        self.anchor = issue('Local synthetic CA', self.ca)
        self.uid = '1234'
        did = 'QUJDRA'
        self.cn = f'lyra.{account_hash(self.uid, did)}.{did}.1'
        self.device_cert = issue(self.cn, self.ca, self.device)

    def proof(self, certificate, public):
        return message((1, certificate.public_bytes(serialization.Encoding.DER)),
                       (2, self.device.sign(pub(self.transient) + public, ec.ECDSA(hashes.SHA256()))))

    def test_proof_rejects_other_account_wrong_key_and_expiry(self):
        public = pub(key())
        credential = self.proof(self.device_cert, public)
        args = (self.anchor, self.uid, 1, pub(self.transient), public)
        self.assertEqual(len(peer_identity(credential, *args)), 64)
        with self.assertRaises(InvalidSignature):
            peer_identity(credential, *args[:-1], pub(key()))
        with self.assertRaisesRegex(ProtocolError, 'certificate_account'):
            peer_identity(credential, self.anchor, '4321', *args[2:])
        with self.assertRaisesRegex(ProtocolError, 'certificate_expired'):
            peer_identity(self.proof(issue(self.cn, self.ca, self.device, end=-1), public), *args)
        with self.assertRaises(InvalidSignature):
            peer_identity(self.proof(issue(self.cn, key(), self.device), public), *args)

    async def test_pairing_completes_encrypted_logical_channel(self):
        suite = self
        class Control:
            def __init__(self, wrong_nonce=False):
                self.inbox = []
                self.phase = 0
                self.wrong_nonce = wrong_nonce

            async def write(self, packet):
                family, data = unpack(packet)
                if self.phase == 0:
                    self.assert_eq(family, 9)
                    embedded = fields(inside(data[3], 4, 2, 1))
                    self.nonce = embedded[3]
                    hello = fields(inside(embedded[5], 6, 8, 7, 2, 6, 2, 1))
                    client_public = inside(hello[5], 2)
                    server_public = pub(suite.transient)
                    secret = suite.transient.exchange(ec.ECDH(),
                        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), client_public))
                    self.secret = secret
                    self.proof_cipher = AESGCM(secret)
                    other_random = b'R' * 32
                    self.cipher = AESGCM(HKDF(hashes.SHA256(), 32, SALT, hello[2] + other_random).derive(secret))
                    hello = message((1, 1), (2, other_random), (3, 16), (4, 8),
                                    (5, message((1, 1), (2, server_public))))
                    proof = sealed(self.proof_cipher, suite.proof(suite.device_cert, client_public))
                    self.inbox.append(envelope(9, message((2, 2), (4, message((2, message((5, 1), (6, b'Redmi'))))))))
                    self.reply(message((1, 5), (6, message((2, 40)))))
                    notify = message((1, hello), (2, proof))
                    if self.wrong_nonce:
                        self.nonce ^= 1
                    self.server_phase(3, notify)
                elif self.phase == 1:
                    signature = opened(self.proof_cipher, inside(data[5], 7, 2, 6, 4, 1))
                    suite.assertTrue(inside(signature, 2))
                    finished = message((1, sealed(self.cipher, self.secret + pub(suite.transient))))
                    self.server_phase(5, finished)
                elif self.phase == 2:
                    suite.assertEqual(fields(opened(self.cipher, data[5]))[1], 1)
                    self.reply(message((1, 2), (3, message((1, 0)))), encrypted=True)
                else:
                    suite.assertEqual(fields(opened(self.cipher, data[5]))[1], 3)
                self.phase += 1

            def assert_eq(self, a, b):
                suite.assertEqual(a, b)

            def server_phase(self, tag, payload):
                pair = message((tag, payload))
                auth = message((2, message((6, pair))))
                self.reply(message((1, 6), (7, auth)))

            def reply(self, payload, encrypted=False):
                self.inbox.append(envelope(17, message((1, 7), (2, 1), (3, self.nonce), (4, int(encrypted)),
                                                       (5, sealed(self.cipher, payload) if encrypted else payload))))

            async def read(self, _timeout):
                return self.inbox.pop(0)

        identity = type('Fixture', (), {'did': b'Mac!', 'uid': self.uid, 'authority': self.anchor,
                                      'key': key(), 'certificate': b'synthetic'})()
        peer = await authenticate(Control(), identity)
        expected = hashlib.sha256(self.device.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()
        self.assertEqual((peer.fingerprint, peer.name), (expected, 'Redmi'))
        wrong_channel = Control(wrong_nonce=True)
        with self.assertRaisesRegex(ProtocolError, 'account_channel'):
            await authenticate(wrong_channel, identity)
        self.assertEqual(wrong_channel.phase, 1)

    async def test_file_capabilities_use_the_verified_channel(self):
        peer = VerifiedPeer('synthetic', 'Redmi', AESGCM(AESGCM.generate_key(bit_length=256)))
        identity = type('Fixture', (), {
            'did': b'Mac!', 'uid': self.uid, 'key': self.device,
            'certificate': self.device_cert.public_bytes(serialization.Encoding.DER),
        })()
        suite = self

        class RegistryControl:
            def __init__(self, cipher, package):
                self.cipher = cipher
                self.package = package

            async def write(self, packet):
                payload = opened(peer.cipher, packet[6:])
                device = fields(inside(payload[1:], 5, 2))
                suite.assertEqual(device[1], b'anDrop')
                suite.assertNotIn(14, device)
                proof = fields(inside(device[15], 3, 4))
                suite.assertEqual(proof[2], identity.certificate)
                suite.device.public_key().verify(proof[3], proof[1], ec.ECDSA(hashes.SHA256()))

            async def read(self):
                services = message(*((14, message((1, service), (2, self.package)))
                                     for service in (b'miLyraShare', b'miLyraShareTransfer')))
                device = services + message((17, b'optional'), (17, b'extension'))
                payload = b'\0' + message((1, 2), (6, message((3, device))))
                encrypted = sealed(self.cipher, payload)
                return struct.pack('!BBHBB', 41, 4, len(encrypted) + 6, 1, 1) + encrypted

        self.assertIs(await check_file_support(RegistryControl(peer.cipher, PHONE_PACKAGE), peer, identity), True)
        self.assertIs(await check_file_support(RegistryControl(peer.cipher, b'other.app'), peer, identity), False)
        other_key = AESGCM(AESGCM.generate_key(bit_length=256))
        self.assertEqual(await check_file_support(RegistryControl(other_key, PHONE_PACKAGE), peer, identity), 'unverified')


if __name__ == '__main__':
    unittest.main()
