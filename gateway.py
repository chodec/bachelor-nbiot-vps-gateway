"""NB-IoT UDP gateway with backward-compatible request deduplication."""

import asyncio
import os
import time
import uuid
from collections import OrderedDict

import aiohttp
from dotenv import load_dotenv

load_dotenv()

AWS_ENDPOINT = os.getenv("AWS_ENDPOINT")
AWS_API_KEY = os.getenv("AWS_API_KEY")
LISTEN_IP = os.getenv("LISTEN_IP", "0.0.0.0")
LISTEN_PORT = int(os.getenv("LISTEN_PORT", "5000"))
SECRET_TOKEN = int(os.environ["SECRET_TOKEN"])

AWS_TIMEOUT_SECONDS = 15
CACHE_TTL_SECONDS = 120
CACHE_MAX_ENTRIES = 1000

# Legacy: [direction:1][device_id:2][token:2][qr_length:1][qr:N]
# New:    [direction:1][device_id:2][token:2][request_id:16][qr_length:1][qr:N]
# New direction bytes: 0x11 (IN), 0x12 (OUT)
# Legacy response: [0x03][status:1]
# New response:    [0x03][status:1][request_id:16]
DIRECTIONS = {0x01: "IN", 0x02: "OUT", 0x11: "IN", 0x12: "OUT"}


class NbIotGatewayProtocol(asyncio.DatagramProtocol):
    def __init__(self):
        super().__init__()
        self.cache = OrderedDict()
        self.inflight = {}

    def connection_made(self, transport):
        self.transport = transport
        print(f"Gateway is listening on UDP port {LISTEN_PORT}...")

    def datagram_received(self, data, addr):
        asyncio.create_task(self.process_packet(data, addr))

    @staticmethod
    def parse_packet(data):
        if len(data) < 6:
            raise ValueError("Packet too short")

        header = data[0]
        direction = DIRECTIONS.get(header)
        if direction is None:
            raise ValueError(f"Unknown direction header: {header:#04x}")

        device_id = int.from_bytes(data[1:3], "big")
        received_token = int.from_bytes(data[3:5], "big")
        if received_token != SECRET_TOKEN:
            raise PermissionError("Invalid device token")

        is_new = header in (0x11, 0x12)
        length_offset = 21 if is_new else 5
        if len(data) <= length_offset:
            raise ValueError("Missing QR length")

        request_id = data[5:21] if is_new else None
        qr_length = data[length_offset]
        qr_bytes = data[length_offset + 1:]
        if len(qr_bytes) != qr_length or not qr_bytes:
            raise ValueError("QR length mismatch or empty QR")

        qr_id = qr_bytes.decode("utf-8")
        return device_id, direction, qr_id, request_id

    @staticmethod
    def response_packet(status, request_id):
        return bytes([0x03, status]) + (request_id or b"")

    async def call_aws(self, direction, qr_id, request_id):
        payload = {"qr_id": qr_id, "direction": direction}
        if request_id is not None:
            payload["request_id"] = str(uuid.UUID(bytes=request_id))

        headers = {
            "Content-Type": "application/json",
            "X-API-Key": AWS_API_KEY,
        }

        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    AWS_ENDPOINT,
                    json=payload,
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=AWS_TIMEOUT_SECONDS),
                ) as response:
                    if response.status != 200:
                        print(f"AWS returned HTTP {response.status}")
                        return 0x02

                    result = await response.json()
                    access = result.get("access") if isinstance(result, dict) else None
                    if not isinstance(access, bool):
                        print("AWS returned an invalid authorization response")
                        return 0x02

                    return 0x01 if access else 0x00
        except (asyncio.TimeoutError, aiohttp.ClientError) as exc:
            print(f"AWS request failed: {exc}")
            return 0x02
        except Exception as exc:
            print(f"Unexpected AWS request error: {exc}")
            return 0x02

    def prune_cache(self):
        now = time.monotonic()
        expired = [key for key, (expires, _, _) in self.cache.items() if expires <= now]
        for key in expired:
            self.cache.pop(key, None)

        while len(self.cache) > CACHE_MAX_ENTRIES:
            self.cache.popitem(last=False)

    async def process_packet(self, data, addr):
        try:
            device_id, direction, qr_id, request_id = self.parse_packet(data)
        except (ValueError, PermissionError, UnicodeDecodeError) as exc:
            print(f"[{addr}] Dropping invalid packet: {exc}")
            return

        print(f"[{addr}] Device {device_id} | {direction} | QR: {qr_id}")

        # Keep the existing 2-byte protocol functional during rollout.
        if request_id is None:
            status = await self.call_aws(direction, qr_id, None)
            self.transport.sendto(self.response_packet(status, None), addr)
            return

        key = (device_id, request_id)
        fingerprint = (direction, qr_id)
        self.prune_cache()

        cached = self.cache.get(key)
        if cached is not None:
            _, previous_fingerprint, status = cached
            if previous_fingerprint != fingerprint:
                print(f"[{addr}] Reused request_id with different payload; rejecting")
                status = 0x02
            else:
                print(f"[{addr}] Duplicate request served from cache")
                self.cache.move_to_end(key)
            self.transport.sendto(self.response_packet(status, request_id), addr)
            return

        pending = self.inflight.get(key)
        if pending is not None:
            previous_fingerprint, task = pending
            if previous_fingerprint != fingerprint:
                print(f"[{addr}] Conflicting in-flight request_id; rejecting")
                self.transport.sendto(self.response_packet(0x02, request_id), addr)
                return
            print(f"[{addr}] Waiting for in-flight duplicate")
        else:
            task = asyncio.create_task(self.call_aws(direction, qr_id, request_id))
            self.inflight[key] = (fingerprint, task)

        try:
            status = await asyncio.shield(task)
        finally:
            # The original task owns the result; all duplicate waiters share it.
            if task.done() and self.inflight.get(key, (None, None))[1] is task:
                self.inflight.pop(key, None)

        if status in (0x00, 0x01):
            self.cache[key] = (time.monotonic() + CACHE_TTL_SECONDS, fingerprint, status)
            self.prune_cache()

        response = self.response_packet(status, request_id)
        self.transport.sendto(response, addr)
        print(f"[{addr}] Sent UDP confirmation: {response.hex()}")


async def main():
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        NbIotGatewayProtocol,
        local_addr=(LISTEN_IP, LISTEN_PORT),
    )
    try:
        await asyncio.Event().wait()
    finally:
        transport.close()


if __name__ == "__main__":
    asyncio.run(main())
