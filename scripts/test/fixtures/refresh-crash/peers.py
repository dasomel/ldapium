"""Scripted syncrepl providers for test-refresh-crash.sh (issue #566).

Each of the PEERS ports answers a bind, waits a random time before it ends the refresh
(or closes the connection), keeps the session for a random time and closes it, so that
one consumer keeps reconnecting while others wait for their refresh turn.
"""

import asyncio
import os
import random

PEERS = int(os.environ.get("PEERS", "4"))
random.seed(int(os.environ.get("SEED", "11")))
REFRESH_MAX = 0.02  # seconds
SESSION_MAX = 0.1  # seconds
DROP = 0.15  # share of refreshes answered by closing the connection


def tlv(tag, value):
    n = len(value)
    length = bytes([n]) if n < 128 else b"\x82" + n.to_bytes(2, "big")
    return bytes([tag]) + length + value


async def message(reader):
    """One LDAPMessage: its message ID element and the tag of its operation."""
    head = await reader.readexactly(2)
    n = head[1]
    if n & 128:
        n = int.from_bytes(await reader.readexactly(n & 127), "big")
    body = await reader.readexactly(n)
    mid = body[: 2 + body[1]]
    return mid, body[len(mid)]


async def serve(reader, writer):
    try:
        while True:
            mid, op = await message(reader)
            if op == 0x60:  # bind: success
                writer.write(tlv(0x30, mid + tlv(0x61, b"\x0a\x01\x00\x04\x00\x04\x00")))
            elif op == 0x63:  # search: end of the refresh, then stay, then close
                await asyncio.sleep(random.random() ** 2 * REFRESH_MAX)
                if random.random() < DROP:
                    break
                info = tlv(0x80, b"1.3.6.1.4.1.4203.1.9.1.4") + tlv(0x81, b"\xa1\x00")
                writer.write(tlv(0x30, mid + tlv(0x79, info)))
                await writer.drain()
                await asyncio.sleep(random.random() * SESSION_MAX)
                break
            else:
                break
            await writer.drain()
    except (OSError, asyncio.IncompleteReadError):
        pass  # slapd closed the connection
    writer.close()


async def main():
    for i in range(PEERS):
        await asyncio.start_server(serve, "127.0.0.1", 3892 + i)
    print("peers listening", flush=True)
    await asyncio.Event().wait()


asyncio.run(main())
