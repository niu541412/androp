# SPDX-License-Identifier: GPL-3.0-only
"""Verify a Xiaomi account peer before offering to remember its device key."""
import asyncio
import base64
from datetime import datetime, timezone
from dataclasses import dataclass, field
import hashlib
import hmac
import ipaddress
import json
import os
import re
import socket
import struct
import sys
import time
import unicodedata

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID

from lyra_control import Control, ProtocolError, envelope, fields, message, unpack
from lyra_discovery import Candidate, LAN_RANGES, discover
from network_routes import interfaces, lan_socket

# Interoperability reference: Mi Clip 5fef1d3 (MIT), same-account device exchange.
SALT = bytes.fromhex('32 9b fc 53 39 36 55 d7 5a b0 83 98 ca 91 91 ef fa a3 37 f2 e0 be b5 73 b1 f9 a3 d0 15 57 64 80')
PHONE_PACKAGE = b'com.miui.mishare.connectivity'


@dataclass(frozen=True)
class VerifiedPeer:
    fingerprint: str
    name: str
    cipher: AESGCM = field(repr=False, compare=False)


def require(condition, reason):
    if not condition:
        raise ProtocolError(reason)


def digest(data):
    return hashlib.sha256(data).digest()


def account_hash(uid, did):
    return base64.urlsafe_b64encode(digest((did + uid).encode('ascii'))).decode('ascii').rstrip('=')


def cert_key(certificate, authority, uid, kind):
    now = datetime.now(timezone.utc)
    for item in (certificate, authority):
        require(item.not_valid_before_utc <= now < item.not_valid_after_utc, 'certificate_expired')
    certificate.verify_directly_issued_by(authority)
    names = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    require(len(names) == 1, 'certificate_subject')
    match = re.fullmatch(r'lyra\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{6,171})\.([0-9]+)', names[0].value)
    require(match is not None, 'certificate_subject')
    proof, did, device_type = match.groups()
    require(device_type == str(kind) and hmac.compare_digest(proof, account_hash(uid, did)), 'certificate_account')
    key = certificate.public_key()
    require(isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1), 'certificate_key')
    return key, did


def peer_identity(credential, authority, uid, kind, remote_public, local_public):
    signed = fields(credential)
    certificate = x509.load_der_x509_certificate(signed[1])
    key, _ = cert_key(certificate, authority, uid, kind)
    key.verify(signed[2], remote_public + local_public, ec.ECDSA(hashes.SHA256()))
    return digest(key.public_bytes(serialization.Encoding.DER,
                                   serialization.PublicFormat.SubjectPublicKeyInfo)).hex()


class Identity:
    def __init__(self, entry):
        require(entry.get('version') == 1 and entry.get('deviceType') == 14, 'identity_format')
        self.uid = entry['accountID']
        require(isinstance(self.uid, str) and re.fullmatch('[0-9]{1,32}', self.uid), 'account_id')
        self.authority = x509.load_pem_x509_certificate(entry['accountCertificate'].encode('ascii'))
        certificate = x509.load_pem_x509_certificate(entry['deviceCertificate'].encode('ascii'))
        public, did = cert_key(certificate, self.authority, self.uid, 14)
        self.key = serialization.load_pem_private_key(entry['privateKey'].encode('ascii'), None)
        require(isinstance(self.key, ec.EllipticCurvePrivateKey) and self.key.public_key() == public
                and did == entry['did'], 'local_key')
        self.did = base64.urlsafe_b64decode(did + '=' * (-len(did) % 4))
        require(len(self.did) == 4, 'device_id')
        self.certificate = certificate.public_bytes(serialization.Encoding.DER)


def inside(value, *tags):
    for tag in tags:
        decoded = fields(value)
        if tag not in decoded:
            raise ProtocolError('field_' + '_'.join(map(str, tags)))
        value = decoded[tag]
    return value


def sealed(cipher, data):
    iv = os.urandom(12)
    return iv + cipher.encrypt(iv, data, None)


def opened(cipher, blob):
    require(isinstance(blob, bytes) and len(blob) >= 28, 'ciphertext')
    return cipher.decrypt(blob[:12], blob[12:], None)


def registry_packet(peer, identity):
    device_id = identity.did.hex().upper().encode()
    challenge = os.urandom(32)
    signature = identity.key.sign(challenge, ec.ECDSA(hashes.SHA256()))
    proof = message((1, challenge), (2, identity.certificate), (3, signature))
    credential = message((1, 1), (3, message((1, 3), (4, proof))))
    name = b'anDrop'
    device = message((1, name), (2, 14), (3, device_id),
                     (4, digest(identity.uid.encode('ascii')).hex().upper().encode()),
                     (10, 5), (15, credential), (16, 2), (18, 131072),
                     (21, 128), (23, device_id), (37, name))
    sync = message((1, 1), (3, 1), (5, message((1, 1), (2, device))))
    payload = sealed(peer.cipher, b'\0' + sync)
    return struct.pack('!BBHBB', 41, 4, len(payload) + 6, 1, 1) + payload


def registry_file_support(packet, peer):
    if len(packet) < 34 or packet[:2] != b'\x29\x04' or packet[4:6] != b'\x01\x01':
        return None
    require(int.from_bytes(packet[2:4], 'big') == len(packet), 'registry_size')
    plaintext = opened(peer.cipher, packet[6:])
    if not plaintext.startswith(b'\0'):
        return None
    body = fields(plaintext[1:], only={1, 5, 6})
    if body.get(1) == 1:
        device = fields(body.get(5), only={2}).get(2)
    elif body.get(1) == 2:
        device = fields(body.get(6), only={3}).get(3)
    else:
        return None
    services = set()
    for service in fields(device, repeated_bytes=14, only={14}).get(14, ()):
        row = fields(service, limit=2048, only={1, 2})
        if row.get(2) == PHONE_PACKAGE:
            services.add(row.get(1))
    return {b'miLyraShare', b'miLyraShareTransfer'} <= services


async def check_file_support(control, peer, identity):
    """Ask the verified peer for services on its current encrypted connection."""
    try:
        async with asyncio.timeout(2):
            await control.write(registry_packet(peer, identity))
            for _ in range(12):
                support = registry_file_support(await control.read(), peer)
                if support is not None:
                    return support
    except InvalidTag:
        return 'unverified'
    except ProtocolError as error:
        return 'unsupported:' + str(error)
    except OSError:
        return 'no_reply'
    return 'no_reply'


async def authenticate(control, identity):
    ephemeral = ec.generate_private_key(ec.SECP256R1())
    public = ephemeral.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    random = os.urandom(32)
    suite = message((1, 1), (2, random), (3, 16), (4, 8), (5, message((1, 1), (2, public))))
    notify = message((1, suite), (2, message((1, 1))), (3, message((1, 1))))
    hello = message((1, 2), (2, 4), (6, message((1, 1), (2, notify))))
    salt = os.urandom(8)
    feature = message((1, salt), (2, digest(salt + digest(identity.uid.encode('ascii')))))
    # The account handshake is carried as the authenticated field of the
    # physical sync request.  Keep the logical and physical wrappers in the
    # same order used by Lyra clients.
    auth_inner = message((1, 6), (7, message((1, 1), (2, hello))))
    service = b'00150323'
    sync = message((1, 10000), (2, 16), (4, service), (5, feature), (8, auth_inner))
    inner = message((1, 5), (6, sync))
    logical_nonce = int.from_bytes(os.urandom(4), 'big') or 1
    logical = message((1, 1), (3, logical_nonce), (5, inner))
    auth = message((2, message((1, logical))))
    connection_id = int.from_bytes(os.urandom(4), 'big') or 1
    device = message((2, f'{int.from_bytes(identity.did, "big"):08X}'.encode()),
                     (3, 1), (4, identity.did), (5, 14), (6, b'anDrop'),
                     (11, b'macOS standalone'), (12, message((1, 1))))
    request = message((1, time.time_ns() // 1000000), (2, device), (3, 256), (4, auth))
    physical = message((1, connection_id), (2, 1), (3, request))
    await control.write(envelope(9, physical))
    phase, info, remote, fingerprint, channel_cipher = 0, None, None, None, None
    async with asyncio.timeout(9):
        for _ in range(20):
            family, frame = unpack(await control.read(4))
            if family == 9:
                if frame.get(2) == 2:
                    info = fields(inside(frame[4], 2))
                continue
            require(frame.get(2) == 1 and frame.get(3) == logical_nonce and
                    type(frame.get(1)) is int and 0 < frame[1] <= 255, 'account_channel')
            nonce = logical_nonce
            if remote is not None:
                require(frame[1] == remote, 'account_peer_changed')
            if phase == 0:
                require(info is not None and frame.get(4, 0) == 0, 'account_hello')
                body = fields(frame.get(5))
                if body.get(1) == 5:
                    remote = frame[1]
                    continue
                require(body.get(1) == 6, 'account_hello')
                server = fields(inside(frame[5], 7, 2, 6, 3))
                selected = fields(server[1])
                server_key = fields(selected[5])
                remote_public = server_key.get(2)
                require(tuple(selected.get(n) for n in (1, 3, 4)) == (1, 16, 8)
                        and isinstance(selected.get(2), bytes) and len(selected[2]) == 32
                        and server_key.get(1) == 1 and isinstance(remote_public, bytes)
                        and len(remote_public) == 65 and remote_public[0] == 4, 'account_suite')
                shared = ephemeral.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), remote_public))
                cipher = AESGCM(shared)
                kind = info.get(5)
                require(kind in (1, 2), 'device_type')
                fingerprint = peer_identity(opened(cipher, server[2]), identity.authority,
                                            identity.uid, kind, remote_public, public)
                proof = identity.key.sign(public + remote_public, ec.ECDSA(hashes.SHA256()))
                proof = sealed(cipher, message((1, identity.certificate), (2, proof)))
                pair = message((1, 3), (4, message((1, proof))))
                handshake = message((1, 2), (2, 4), (6, pair))
                body = message((1, 6), (7, message((1, 1), (2, handshake))))
                remote = frame[1]
                await control.write(envelope(17, message((1, 1), (2, remote), (3, nonce), (5, body))))
                channel_cipher = AESGCM(HKDF(hashes.SHA256(), 32, SALT, random + selected[2]).derive(shared))
                phase = 1
            elif phase == 1:
                require(frame.get(4, 0) == 0, 'account_finished')
                confirmation = opened(channel_cipher, inside(frame[5], 7, 2, 6, 5, 1))
                require(hmac.compare_digest(confirmation, shared + remote_public), 'account_confirmation')
                body = message((1, 1), (2, message((2, service), (4, 16), (5, 10000), (6, 256), (7, 1))))
                await control.write(envelope(17, message((1, 1), (2, remote), (3, nonce),
                                                         (4, 1), (5, sealed(channel_cipher, body)))))
                phase = 2
            else:
                require(frame.get(4) == 1, 'account_channel')
                result = fields(opened(channel_cipher, frame[5]))
                require(result.get(1) == 2 and fields(result[3]).get(1, 0) == 0, 'account_service')
                body = message((1, 3), (4, b''))
                await control.write(envelope(17, message((1, 1), (2, remote), (3, nonce),
                                                         (4, 1), (5, sealed(channel_cipher, body)))))
                name = info.get(6, b'')
                if isinstance(name, bytes):
                    name = ''.join(c for c in name.decode('utf-8', 'replace')
                                   if unicodedata.category(c)[0] != 'C').strip()[:48]
                else:
                    name = ''
                return VerifiedPeer(fingerprint, name, channel_cipher)
    raise ProtocolError('account_incomplete')


async def find_peers(identity):
    links = [link for link in await asyncio.to_thread(interfaces)
             if link.interface.startswith('en') and any(ipaddress.IPv4Address(link.address) in n for n in LAN_RANGES)][:4]
    local = {link.address for link in links}

    async def collect(link):
        result = {}
        try:
            async for peer in discover(link, local, 4, account_candidates=True):
                if isinstance(peer, Candidate) and len(result) < 12:
                    result[(peer.host, peer.port)] = peer
        except OSError:
            pass
        return result.values()

    candidates = [peer for group in await asyncio.gather(*(collect(link) for link in links)) for peer in group]
    found = {}
    failures = {}
    for peer in sorted(candidates, key=lambda peer: peer.medium != 256)[:6]:
        try:
            with lan_socket(peer.local_address, socket.SOCK_DGRAM) as sock:
                sock.connect((peer.host, peer.port))
                control = Control(sock)
                verified = await authenticate(control, identity)
                support = await check_file_support(control, verified, identity)
                previous = found.get(verified.fingerprint)
                if previous is None or support is True or (
                    support is False and previous['fileService'] is not True
                ):
                    found[verified.fingerprint] = {
                        'id': verified.fingerprint,
                        'name': verified.name or ('Xiaomi tablet' if peer.kind == 'tablet' else 'Xiaomi phone'),
                        'fileService': support,
                    }
        except ProtocolError as exc:
            failures[str(exc)] = failures.get(str(exc), 0) + 1
        except (OSError, TimeoutError):
            failures['network'] = failures.get('network', 0) + 1
        except (ValueError, KeyError, IndexError) as exc:
            failures[type(exc).__name__] = failures.get(type(exc).__name__, 0) + 1
        except Exception:
            failures['verification'] = failures.get('verification', 0) + 1
    return list(found.values()), failures


def pairing_worker():
    try:
        line = sys.stdin.buffer.readline(512 * 1024)
        found, failures = asyncio.run(find_peers(Identity(json.loads(line))))
        print(json.dumps({'state': 'devices', 'devices': found, 'failures': failures}), flush=True)
    except Exception:
        print('{"state":"failed"}', flush=True)
