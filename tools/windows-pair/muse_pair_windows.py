#!/usr/bin/env python3
"""Windows BLE pairing helper for MuseDive for iPhone.

Port of the macOS helper in notef-neighbor/musedive-iphone
(Scripts/muse-pair.swift + Sources/Core/MusePairing.swift), which itself
adapts the Muse Gadget SDK Community Pairing v5 protocol (Apache-2.0).

Advertises the Muse Link BLE setup service, completes pairing with the
iPhone Muse app, verifies credentials against /fetch_vms, and writes the
pairing JSON. Paste that JSON into MuseDive's Import field on the iPhone.

Usage:
  python muse_pair_windows.py --token-file sdk-token.txt [--out muse-pairing.json]
"""
import argparse
import asyncio
import base64
import hashlib
import hmac as hmac_mod
import json
import os
import secrets
import sys
import urllib.request

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

SERVICE_UUID = "7fdd3d1c-38ea-46cf-8b46-314ecf5f240c"
RX_UUID = "4d593029-28a2-4a6e-a1f0-3c2d5e8f9b01"
TX_UUID = "d75dc4ca-7b2b-4e9c-8f0a-1d2e3f4a5b6c"
DEFAULT_API_BASE = "https://api.muse.ai"
DEFAULT_NOISE_HOST = "hatch.metaaivm.com"
ALLOWED_API_URLS = {"https://api.muse.ai", "https://hatch-api.meta.ai"}
ALLOWED_NOISE_HOSTS = {"hatch.metaaivm.com"}


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64u_decode(text, max_chars=4096) -> bytes:
    if not isinstance(text, str) or not text or len(text) > max_chars or len(text) % 4 == 1:
        raise ValueError("invalid base64url")
    if any(not (c.isalnum() and c.isascii() or c in "-_") for c in text):
        raise ValueError("invalid base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# --- BLE chunk framing (MuseBLEFraming) ---

CHUNK_MAGIC = 0xFE
HEADER_BYTES = 3
MAX_PACKET_BYTES = 160
MAX_CHUNKS = 255
MAX_MESSAGE_BYTES = 8192


def encode_chunks(data: bytes, mtu: int = 185):
    notify_max = min(mtu - 3 if mtu > 3 else 20, MAX_PACKET_BYTES)
    usable = max(1, notify_max - HEADER_BYTES)
    if not data:
        return [bytes([CHUNK_MAGIC, 0, 1])]
    total = (len(data) + usable - 1) // usable
    if total > MAX_CHUNKS:
        raise ValueError("error_payload_too_large")
    return [
        bytes([CHUNK_MAGIC, i, total]) + data[i * usable:(i + 1) * usable]
        for i in range(total)
    ]


class ChunkAssembler:
    def __init__(self, max_bytes=MAX_MESSAGE_BYTES):
        self.max_bytes = max_bytes
        self.reset()

    def reset(self):
        self.buf = bytearray()
        self.total = 0
        self.next = 0

    def feed(self, packet: bytes):
        if len(packet) < HEADER_BYTES or packet[0] != CHUNK_MAGIC:
            return bytes(packet)
        index, tot = packet[1], packet[2]
        fragment = packet[HEADER_BYTES:]
        if tot == 0:
            self.reset()
            return None
        if index == 0 or tot != self.total:
            self.reset()
            self.total = tot
        if index != self.next or index >= self.total:
            self.reset()
            return None
        if len(self.buf) + len(fragment) > self.max_bytes:
            self.reset()
            return None
        self.buf += fragment
        self.next = index + 1
        if self.next < self.total:
            return None
        message = bytes(self.buf)
        self.reset()
        return message


# --- Community Pairing v5 session (MusePairingSession) ---

class PairingError(Exception):
    def __init__(self, status):
        self.status = status


class PairingSession:
    VERSION = 5
    MODEL = "hatch_link"
    CIPHER_SUITE = "p256-hkdf-sha256-aes-gcm-v1"
    POLICY_APP = "confirm_app"
    AUTH_COMMUNITY = "none"
    RECORD_LABEL = "hatch-link ble setup v1"
    SESSION_ID_LABEL = b"hatch-link session id v1"

    def __init__(self, node_id, device_id, mac, firmware_version, sdk_token):
        self.node_id = node_id
        self.device_id = device_id
        self.mac = mac
        self.firmware_version = firmware_version or "unknown"
        self.sdk_token = sdk_token
        self.state = "idle"
        self.rx_key = None
        self.tx_key = None
        self.session_id_b64 = ""
        self.rx_counter = 0
        self.tx_counter = 0

    @property
    def is_confirmed(self):
        return self.state in ("ready", "provisioning")

    def reset(self):
        self.state = "idle"
        self.rx_key = self.tx_key = None
        self.session_id_b64 = ""
        self.rx_counter = self.tx_counter = 0

    def device_info(self, network_ready=True):
        return {
            "type": "device_info",
            "node_id": self.node_id,
            "version": self.firmware_version,
            "device_id": self.device_id,
            "mac": self.mac,
            "model": self.MODEL,
            "pairing_protocol": self.VERSION,
            "pairing_auth": self.AUTH_COMMUNITY,
            "pairing_auth_epoch": 0,
            "pairing_policy": self.POLICY_APP,
            "build_sha": "",
            "network_ready": network_ready,
        }

    def build_transcript(self, mobile_pub, device_pub, mobile_nonce, device_nonce):
        lines = [
            f"hatch-link-pairing-v{self.VERSION}",
            f"version={self.VERSION}",
            "initiator_role=mobile",
            "responder_role=link",
            f"device_id={self.device_id}",
            f"node_id={self.node_id}",
            f"mac={self.mac}",
            f"model={self.MODEL}",
            f"firmware_version={self.firmware_version}",
            f"selected_cipher_suite={self.CIPHER_SUITE}",
            f"pairing_auth={self.AUTH_COMMUNITY}",
            "pairing_auth_epoch=0",
            f"pairing_policy={self.POLICY_APP}",
            "confirm_timeout_seconds=0",
            f"mobile_pub={mobile_pub}",
            f"device_pub={device_pub}",
            f"mobile_nonce={mobile_nonce}",
            f"device_nonce={device_nonce}",
        ]
        return "\n".join(lines)

    @staticmethod
    def derive_session_keys(ecdh_secret, mobile_nonce, device_nonce, transcript_hash):
        salt = hashlib.sha256(mobile_nonce + device_nonce + transcript_hash).digest()
        session_secret = HKDF(
            algorithm=hashes.SHA256(), length=32, salt=salt,
            info=PairingSession.RECORD_LABEL.encode(),
        ).derive(ecdh_secret)
        mobile_tx = HKDFExpand(
            algorithm=hashes.SHA256(), length=32, info=b"mobile->device",
        ).derive(session_secret)
        mobile_rx = HKDFExpand(
            algorithm=hashes.SHA256(), length=32, info=b"device->mobile",
        ).derive(session_secret)
        sid_hash = hashlib.sha256(
            PairingSession.SESSION_ID_LABEL + transcript_hash + ecdh_secret
        ).digest()
        return mobile_tx, mobile_rx, sid_hash[:16]

    @staticmethod
    def record_nonce(direction, counter):
        return bytes([direction, 0, 0, 0]) + counter.to_bytes(8, "big")

    @staticmethod
    def record_aad(session_id_b64, direction, counter):
        arrow = "m2d" if direction == 0 else "d2m"
        return f"{PairingSession.RECORD_LABEL}|{session_id_b64}|{arrow}|{counter}".encode()

    def handle_hello(self, message, device_private_key=None, device_nonce=None):
        if (message.get("version") != self.VERSION
                or message.get("pairing_auth") != self.AUTH_COMMUNITY
                or message.get("pairing_policy") != self.POLICY_APP):
            raise PairingError("error_pairing_invalid_hello")
        self.reset()
        try:
            mobile_pub_data = b64u_decode(message.get("mobile_pub"))
            mobile_nonce_data = b64u_decode(message.get("mobile_nonce"))
            if len(mobile_pub_data) != 65 or mobile_pub_data[0] != 0x04 or len(mobile_nonce_data) != 16:
                raise ValueError
            peer_pub = ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256R1(), mobile_pub_data)
        except Exception:
            self.reset()
            raise PairingError("error_pairing_invalid_hello")

        priv = device_private_key or ec.generate_private_key(ec.SECP256R1())
        dev_pub_data = priv.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint)
        dev_nonce_data = device_nonce if device_nonce is not None else secrets.token_bytes(16)
        transcript = self.build_transcript(
            b64u_encode(mobile_pub_data), b64u_encode(dev_pub_data),
            b64u_encode(mobile_nonce_data), b64u_encode(dev_nonce_data))
        transcript_hash = hashlib.sha256(transcript.encode()).digest()
        ecdh_secret = priv.exchange(ec.ECDH(), peer_pub)
        mobile_tx, mobile_rx, session_id = self.derive_session_keys(
            ecdh_secret, mobile_nonce_data, dev_nonce_data, transcript_hash)
        self.rx_key = mobile_tx
        self.tx_key = mobile_rx
        self.session_id_b64 = b64u_encode(session_id)
        self.rx_counter = self.tx_counter = 0
        self.state = "wait_client_finished"
        return {
            "type": "pairing_ready",
            "version": self.VERSION,
            "device_id": self.device_id,
            "node_id": self.node_id,
            "mac": self.mac,
            "model": self.MODEL,
            "firmware_version": self.firmware_version,
            "pairing_auth": self.AUTH_COMMUNITY,
            "pairing_auth_epoch": 0,
            "pairing_policy": self.POLICY_APP,
            "device_pub": b64u_encode(dev_pub_data),
            "device_nonce": b64u_encode(dev_nonce_data),
            "transcript_hash": b64u_encode(transcript_hash),
            "session_id": self.session_id_b64,
        }

    def decrypt(self, envelope):
        if self.state == "idle" or self.rx_key is None:
            self.reset()
            raise PairingError("error_pairing_decrypt")
        try:
            counter_str = envelope.get("counter")
            if (envelope.get("session_id") != self.session_id_b64
                    or not isinstance(counter_str, str)
                    or not counter_str.isascii() or not counter_str.isdigit()
                    or int(counter_str) != self.rx_counter):
                raise ValueError
            counter = int(counter_str)
            ct = b64u_decode(envelope.get("ciphertext"), max_chars=16384)
            tag = b64u_decode(envelope.get("tag"))
            if len(tag) != 16:
                raise ValueError
            nonce = self.record_nonce(0, counter)
            aad = self.record_aad(self.session_id_b64, 0, counter)
            plain = AESGCM(self.rx_key).decrypt(nonce, ct + tag, aad)
            text = plain.decode()
            self.rx_counter += 1
            return text
        except Exception:
            self.reset()
            raise PairingError("error_pairing_decrypt")

    def handle_client_finished(self, command):
        if (len(command) != 1
                or command.get("action") != "pairing_client_finished"
                or self.state != "wait_client_finished"
                or self.rx_counter != 1):
            self.reset()
            return False
        self.state = "ready"
        return True

    def mark_provisioning(self):
        if self.state == "ready":
            self.state = "provisioning"
        return self.state == "provisioning"

    def encrypt_json(self, plaintext):
        if self.state == "idle" or self.tx_key is None:
            return None
        counter = self.tx_counter
        nonce = self.record_nonce(1, counter)
        aad = self.record_aad(self.session_id_b64, 1, counter)
        sealed = AESGCM(self.tx_key).encrypt(nonce, plaintext.encode(), aad)
        self.tx_counter += 1
        return {
            "type": "pairing_encrypted",
            "session_id": self.session_id_b64,
            "counter": str(counter),
            "ciphertext": b64u_encode(sealed[:-16]),
            "tag": b64u_encode(sealed[-16:]),
        }

    def encrypt_status(self, status):
        msg = {"type": "status", "status": status}
        if self.sdk_token and status == "pairing_confirmed":
            msg["sdk_token"] = self.sdk_token
        return self.encrypt_json(json.dumps(msg, sort_keys=True, separators=(",", ":")))


def api_allowed(url):
    return not url or url in ALLOWED_API_URLS


def noise_allowed(host):
    return not host or host in ALLOWED_NOISE_HOSTS


def sanitize_preferred_vm(value):
    if (isinstance(value, str) and 0 < len(value) <= 64
            and all(0x21 <= ord(c) <= 0x7E for c in value)):
        return value
    return ""


class Pairer:
    SENSITIVE = {"provision", "provision_v2", "wifi_scan", "ota", "device.ota",
                 "unpair", "set_wifi", "set_auth"}

    def __init__(self, sdk_token, out_path, send_bytes):
        self.sdk_token = sdk_token
        self.out_path = out_path
        self.send_bytes = send_bytes  # async callable(bytes)
        hex6 = f"{secrets.randbelow(0x1000000):06x}"
        mac = f"02:ad:70:{hex6[0:2]}:{hex6[2:4]}:{hex6[4:6]}"
        self.session = PairingSession(
            node_id=f"gadget-{hex6}",
            device_id=f"hatch-link:{mac}",
            mac=mac,
            firmware_version="0.2.0",
            sdk_token=sdk_token,
        )
        self.assembler = ChunkAssembler()
        self.plaintext_blocked = False
        self.completed = False
        self.done = asyncio.Event()

    async def feed_packet(self, packet: bytes):
        message = self.assembler.feed(packet)
        if message is not None:
            await self.handle_message(message, decrypted=False)

    async def send_json(self, obj):
        data = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
        for chunk in encode_chunks(data):
            await self.send_bytes(chunk)

    async def send_status(self, status):
        env = self.session.encrypt_status(status)
        if env is not None:
            await self.send_json(env)
        else:
            for chunk in encode_chunks(status.encode()):
                await self.send_bytes(chunk)

    async def send_encrypted_json(self, obj):
        text = json.dumps(obj, sort_keys=True, separators=(",", ":"))
        env = self.session.encrypt_json(text)
        if env is not None:
            await self.send_json(env)

    async def handle_message(self, raw: bytes, decrypted: bool):
        try:
            obj = json.loads(raw)
            if not isinstance(obj, dict):
                raise ValueError
        except Exception:
            await self.send_status("error_invalid_command")
            return
        action = obj.get("action", "")
        print(f"RX action={action} decrypted={decrypted}", flush=True)

        if not decrypted and action == "pairing_client_hello":
            try:
                ready = self.session.handle_hello(obj)
                self.plaintext_blocked = True
                await self.send_json(ready)
            except PairingError as e:
                await self.send_status(e.status)
        elif not decrypted and action == "pairing_encrypted":
            try:
                plain = self.session.decrypt(obj)
                await self.handle_message(plain.encode(), decrypted=True)
            except PairingError as e:
                await self.send_status(e.status)
        elif action == "get_device_info":
            await self.send_json(self.session.device_info(network_ready=True))
        elif not decrypted and self.plaintext_blocked:
            pass
        elif not decrypted and action in self.SENSITIVE:
            await self.send_status("error_encryption_required")
        elif decrypted and action == "pairing_client_finished":
            if self.session.handle_client_finished(obj):
                print("Pairing confirmed by Muse app!", flush=True)
                await self.send_status("pairing_confirmed")
            else:
                await self.send_status("error_pairing_decrypt")
        elif decrypted and action in self.SENSITIVE and not self.session.is_confirmed:
            await self.send_status("error_pairing_confirm_required")
        elif decrypted and action == "wifi_scan":
            await self.send_encrypted_json({
                "type": "wifi_scan_result",
                "networks": [{"ssid": "Use current connection", "rssi": -40, "secure": False}],
            })
        elif decrypted and action == "provision_v2":
            await self.handle_provision(obj)
        else:
            await self.send_status("error_unknown_action")

    async def handle_provision(self, cmd):
        def s(k):
            v = cmd.get(k)
            return v if isinstance(v, str) else ""

        if (not isinstance(cmd.get("ssid"), str)
                or not isinstance(cmd.get("password"), str)
                or not s("access_token") or not s("refresh_token")
                or s("token_type") != "device"):
            await self.send_status("error_missing_credentials")
            return
        api_url, api_url_v2, noise_host = s("api_url"), s("api_url_v2"), s("noise_host")
        if not (api_allowed(api_url) and api_allowed(api_url_v2) and noise_allowed(noise_host)):
            await self.send_status("error_invalid_host")
            return
        if not self.session.mark_provisioning():
            await self.send_status("error_pairing_confirm_required")
            return
        record = {
            "node_id": self.session.node_id,
            "access_token": s("access_token"),
            "refresh_token": s("refresh_token"),
            "username": s("username"),
            "api_url": api_url,
            "api_url_v2": api_url_v2 or DEFAULT_API_BASE,
            "noise_host": noise_host or DEFAULT_NOISE_HOST,
            "preferred_vm_id": sanitize_preferred_vm(cmd.get("preferred_vm_id")),
            "sdk_token": self.sdk_token,
        }
        await self.send_status("wifi_connecting")
        await self.send_status("wifi_connected")

        base = record["api_url_v2"] if api_allowed(record["api_url_v2"]) else DEFAULT_API_BASE
        root = base.rstrip("/")
        req = urllib.request.Request(root + "/fetch_vms", method="GET")
        req.add_header("Authorization", f"Bearer {record['access_token']}")
        req.add_header("X-API-Version", "1.0.0")
        req.add_header("User-Agent", "advpilot-ios/0.2.0")
        try:
            def fetch():
                with urllib.request.urlopen(req, timeout=20) as resp:
                    return resp.status, resp.read()
            code, _ = await asyncio.get_running_loop().run_in_executor(None, fetch)
        except Exception as e:
            print(f"VM verify failed: {e}", file=sys.stderr, flush=True)
            await self.send_status("error_auth_failed")
            return
        if code != 200:
            print(f"VM verify rejected: HTTP {code}", file=sys.stderr, flush=True)
            await self.send_status("error_auth_failed")
            return

        parent = os.path.dirname(os.path.abspath(self.out_path))
        os.makedirs(parent, exist_ok=True)
        fd = os.open(self.out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(record, f, sort_keys=True)
        self.completed = True
        await self.send_status("auth_ok")
        print(f"PAIRED_OK saved={self.out_path} node_id={record['node_id']}", flush=True)
        self.done.set()


async def run_ble(pairer: Pairer, name: str, timeout: float):
    from bless import (BlessServer, GATTAttributePermissions,
                       GATTCharacteristicProperties)

    server = BlessServer(name=name, name_overwrite=True)
    tx_queue = asyncio.Queue()

    async def send_bytes(chunk: bytes):
        await tx_queue.put(chunk)

    pairer.send_bytes = send_bytes

    _loop = asyncio.get_running_loop()

    def write_request(characteristic, value, **kwargs):
        data = bytes(value)
        asyncio.run_coroutine_threadsafe(pairer.feed_packet(data), _loop)

    def read_request(characteristic, **kwargs):
        return characteristic.value or bytearray()

    server.write_request_func = write_request
    server.read_request_func = read_request

    await server.add_new_service(SERVICE_UUID)
    await server.add_new_characteristic(
        SERVICE_UUID, RX_UUID,
        GATTCharacteristicProperties.write | GATTCharacteristicProperties.write_without_response,
        None, GATTAttributePermissions.writeable)
    await server.add_new_characteristic(
        SERVICE_UUID, TX_UUID,
        GATTCharacteristicProperties.read | GATTCharacteristicProperties.notify,
        bytearray(), GATTAttributePermissions.readable)

    await server.start()
    print(f"READY name={name} node_id={pairer.session.node_id}", flush=True)
    print("In the iPhone Muse app: Settings > Devices > Developer mode > "
          "Allow community devices -> Add Device -> select this PC", flush=True)

    async def tx_pump():
        tx_char = server.get_characteristic(TX_UUID)
        while True:
            chunk = await tx_queue.get()
            tx_char.value = bytearray(chunk)
            server.update_value(SERVICE_UUID, TX_UUID)
            await asyncio.sleep(0.02)

    pump = asyncio.create_task(tx_pump())
    try:
        await asyncio.wait_for(pairer.done.wait(), timeout=timeout)
        await asyncio.sleep(1.5)
    except asyncio.TimeoutError:
        print(f"Pairing timed out after {int(timeout)}s", file=sys.stderr)
        return 1
    finally:
        pump.cancel()
        await server.stop()
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--token-file", required=True)
    ap.add_argument("--out", default="muse-pairing.json")
    ap.add_argument("--name", default="MG-win")
    ap.add_argument("--timeout", type=float, default=600)
    args = ap.parse_args()

    with open(args.token_file, encoding="utf-8") as f:
        token = f.read().strip()
    if not token.startswith("mgst_") or len(token) < 12:
        print("SDK token must start with mgst_", file=sys.stderr)
        return 2

    async def placeholder(chunk):
        raise RuntimeError("BLE not started")

    pairer = Pairer(token, args.out, placeholder)
    return asyncio.run(run_ble(pairer, args.name, args.timeout))


if __name__ == "__main__":
    sys.exit(main())
