import asyncio
import os
import aiohttp
from dotenv import load_dotenv

load_dotenv()

AWS_ENDPOINT = os.getenv("AWS_ENDPOINT")
AWS_API_KEY = os.getenv("AWS_API_KEY")
LISTEN_IP = os.getenv("LISTEN_IP", "0.0.0.0")
LISTEN_PORT = int(os.getenv("LISTEN_PORT", "5000"))
SECRET_TOKEN = int(os.getenv("SECRET_TOKEN", "43707"))

class NbIotGatewayProtocol(asyncio.DatagramProtocol):
    def __init__(self):
        super().__init__()

    def connection_made(self, transport):
        self.transport = transport
        print(f"Gateway is listening on UDP port {LISTEN_PORT}...")

    def datagram_received(self, data, addr):
        asyncio.create_task(self.process_packet(data, addr))

    async def process_packet(self, data, addr):
        if len(data) < 7:
            print(f"[{addr}] Malformed packet (too short). Dropping.")
            return

        try:
            header = data[0]
            device_id = int.from_bytes(data[1:3], byteorder='big')
            received_token = int.from_bytes(data[3:5], byteorder='big')
            payload_len = data[5]

            if received_token != SECRET_TOKEN:
                print(f"[{addr}] UNAUTHORIZED PACKET! Invalid token {hex(received_token)} from Device {device_id}. Dropping.")
                return

            if len(data) < 6 + payload_len:
                print(f"[{addr}] Packet length mismatch. Dropping.")
                return

            qr_payload = data[6:6+payload_len].decode('utf-8')

            if header == 0x01:
                direction = "IN"
            elif header == 0x02:
                direction = "OUT"
            else:
                print(f"[{addr}] Unknown header {hex(header)} from Device {device_id}. Dropping.")
                return

            print(f"[{addr}] Auth OK | Device ID: {device_id} | Direction: {direction} | QR: {qr_payload}")

            async with aiohttp.ClientSession() as session:
                payload_json = {
                    "qr_id": qr_payload,
                    "direction": direction
                }

                headers = {
                    "Content-Type": "application/json",
                    "X-API-Key": AWS_API_KEY
                }

                async with session.post(AWS_ENDPOINT, json=payload_json, headers=headers, timeout=4) as response:
                    if response.status == 200:
                        result = await response.json()
                        access_granted = result.get("access", False)
                    else:
                        print(f"[{addr}] AWS error status: {response.status}")
                        access_granted = False

                    print(f"[{addr}] AWS Access Result: {access_granted}")

                    response_header = b'\x03'
                    response_status = b'\x01' if access_granted else b'\x00'

                    udp_response = response_header + response_status
                    self.transport.sendto(udp_response, addr)
                    print(f"[{addr}] Sent UDP confirmation: {udp_response.hex()}")

        except asyncio.TimeoutError:
            print(f"[{addr}] AWS request timeouted.")
            self.transport.sendto(b'\x03\x02', addr)

        except Exception as e:
            print(f"[{addr}] Error processing data: {e}")

async def main():
    loop = asyncio.get_running_loop()
    transport, protocol = await loop.create_datagram_endpoint(
        lambda: NbIotGatewayProtocol(),
        local_addr=(LISTEN_IP, LISTEN_PORT)
    )

    try:
        await asyncio.sleep(3600 * 24 * 365)
    finally:
        transport.close()

if __name__ == "__main__":
    asyncio.run(main())
