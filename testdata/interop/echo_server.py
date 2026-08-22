#!/usr/bin/env python3

import asyncio
import sys


class DatagramEcho(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, address):
        self.transport.sendto(data, address)


async def echo_stream(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except ConnectionError:
            pass


async def main(ports):
    loop = asyncio.get_running_loop()
    transports = []
    servers = []
    try:
        for port in ports:
            transport, _ = await loop.create_datagram_endpoint(
                DatagramEcho,
                local_addr=("0.0.0.0", port),
            )
            transports.append(transport)
            servers.append(await asyncio.start_server(echo_stream, "0.0.0.0", port))
        print(f"echo server listening on {','.join(map(str, ports))}", flush=True)
        await asyncio.gather(*(server.serve_forever() for server in servers))
    finally:
        for server in servers:
            server.close()
        for transport in transports:
            transport.close()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("usage: echo_server.py PORT [PORT ...]")
    asyncio.run(main([int(argument) for argument in sys.argv[1:]]))
