#!/usr/bin/env python3
"""Pinned Telethon MTProxy client against Spike and a private fake DC."""

import argparse
import asyncio
from collections import defaultdict
import hashlib
import json
import logging
import os
from pathlib import Path
import socket
import tempfile
import time

import telethon
from telethon.crypto import AESModeCTR
from telethon.network.connection import (
    ConnectionTcpMTProxyAbridged,
    ConnectionTcpMTProxyIntermediate,
    ConnectionTcpMTProxyRandomizedIntermediate,
)


TELETHON_VERSION = "1.42.0"
CLASSIC_SECRET = "0123456789abcdef0123456789abcdef"
PADDED_SECRET = f"dd{CLASSIC_SECRET}"
WRONG_SECRET = "fedcba9876543210fedcba9876543210"
CODEC_TAGS = {
    b"\xef\xef\xef\xef": "abridged",
    b"\xee\xee\xee\xee": "intermediate",
    b"\xdd\xdd\xdd\xdd": "randomized-intermediate",
}
LOGGERS = defaultdict(lambda: logging.getLogger("telethon-reference"))


def reserve_port(host: str, family: int) -> int:
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return sock.getsockname()[1]


class FakeDc:
    def __init__(self, host: str, family: int):
        self.host = host
        self.family = family
        self.port = reserve_port(host, family)
        self.server = None
        self.connections = 0
        self.tags = set()
        self.tasks = set()

    async def start(self):
        self.server = await asyncio.start_server(
            self._accept, self.host, self.port, family=self.family
        )

    async def _accept(self, reader, writer):
        task = asyncio.current_task()
        self.tasks.add(task)
        self.connections += 1
        try:
            header = await reader.readexactly(64)
            decrypt = AESModeCTR(header[8:40], header[40:56])
            decrypted_header = decrypt.encrypt(header)
            tag = decrypted_header[56:60]
            if tag not in CODEC_TAGS:
                raise AssertionError(f"unknown direct transport tag {tag.hex()}")
            self.tags.add(CODEC_TAGS[tag])

            reversed_key_iv = header[8:56][::-1]
            encrypt = AESModeCTR(reversed_key_iv[:32], reversed_key_iv[32:48])
            while data := await reader.read(65536):
                writer.write(encrypt.encrypt(decrypt.encrypt(data)))
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except ConnectionError:
                pass
            finally:
                self.tasks.discard(task)

    async def close(self):
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
        for task in list(self.tasks):
            task.cancel()
        if self.tasks:
            await asyncio.gather(*self.tasks, return_exceptions=True)


class SpikeRuntime:
    def __init__(
        self,
        root: Path,
        spike: str,
        name: str,
        secret: str,
        dc: FakeDc,
        ipv6: bool,
        dead_first: bool = False,
    ):
        self.root = root / name
        self.spike = spike
        self.name = name
        self.secret = secret
        self.dc = dc
        self.ipv6 = ipv6
        self.dead_first = dead_first
        self.listen_port = reserve_port("127.0.0.1", socket.AF_INET)
        self.process = None
        self.log_handle = None

    async def start(self):
        cache = self.root / "cache"
        state = self.root / "state"
        runtime = self.root / "runtime"
        for directory in (cache / "mtproto", state, runtime):
            directory.mkdir(parents=True, exist_ok=True)

        options = []
        if self.dead_first:
            options.append(
                {
                    "id": 2,
                    "ip": self.dc.host,
                    "port": reserve_port(self.dc.host, self.dc.family),
                    "flags": 17 if self.ipv6 else 16,
                }
            )
        options.append(
            {
                "id": 2,
                "ip": self.dc.host,
                "port": self.dc.port,
                "flags": 17 if self.ipv6 else 16,
            }
        )
        source_url = "http://127.0.0.1:9/mtproto-dc-config.json"
        (cache / "mtproto/dc-config.json").write_text(
            json.dumps(
                {
                    "version": 1,
                    "spike_source_url": source_url,
                    "options": options,
                }
            ),
            encoding="utf-8",
        )
        profile = self.root / "profile.conf"
        profile.write_text(
            "\n".join(
                [
                    "[General]",
                    "loglevel = warning",
                    "[MTProto]",
                    "interface = 127.0.0.1",
                    f"port = {self.listen_port}",
                    f"secret = {self.secret}",
                    f"ipv6 = {'true' if self.ipv6 else 'false'}",
                    f"dc-config-url = {source_url}",
                    "[Rule]",
                    "FINAL,DIRECT",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        log_dir = Path(os.environ.get("SPIKE_INTEROP_LOG_DIR", self.root / "logs"))
        log_dir.mkdir(parents=True, exist_ok=True)
        self.log_handle = (log_dir / f"mtproto-{self.name}.log").open("wb")
        http_port = reserve_port("127.0.0.1", socket.AF_INET)
        socks_port = reserve_port("127.0.0.1", socket.AF_INET)
        self.process = await asyncio.create_subprocess_exec(
            self.spike,
            "run",
            "--file",
            str(profile),
            "--cache-dir",
            str(cache),
            "--state-dir",
            str(state),
            "--runtime-dir",
            str(runtime),
            "--no-profile-watch",
            "--listen",
            "127.0.0.1",
            "--http-port",
            str(http_port),
            "--socks-port",
            str(socks_port),
            "--tcp-idle-timeout",
            "300",
            stdin=asyncio.subprocess.DEVNULL,
            stdout=self.log_handle,
            stderr=self.log_handle,
        )
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.process.returncode is not None:
                raise AssertionError(f"Spike {self.name} exited with {self.process.returncode}")
            try:
                reader, writer = await asyncio.open_connection("127.0.0.1", self.listen_port)
                writer.close()
                await writer.wait_closed()
                return
            except OSError:
                await asyncio.sleep(0.025)
        raise AssertionError(f"Spike {self.name} listener did not start")

    async def close(self):
        if self.process is not None and self.process.returncode is None:
            self.process.terminate()
            try:
                await asyncio.wait_for(self.process.wait(), 10)
            except asyncio.TimeoutError:
                self.process.kill()
                await self.process.wait()
        if self.log_handle is not None:
            self.log_handle.close()


def new_connection(codec, runtime: SpikeRuntime, secret: str | None = None):
    return codec(
        "127.0.0.1",
        443,
        2,
        loggers=LOGGERS,
        proxy=("127.0.0.1", runtime.listen_port, secret or runtime.secret),
    )


async def connect(codec, runtime: SpikeRuntime, secret: str | None = None):
    connection = new_connection(codec, runtime, secret)
    await asyncio.wait_for(connection.connect(timeout=5), 8)
    return connection


async def exchange(connection, label: str, count: int = 1):
    for sequence in range(count):
        payload = hashlib.sha256(f"{label}-{sequence}".encode()).digest() * 8
        await asyncio.wait_for(connection.send(payload), 2)
        actual = await asyncio.wait_for(connection.recv(), 5)
        if actual != payload:
            raise AssertionError(f"{label}: payload mismatch")


async def connect_exchange(codec, runtime: SpikeRuntime, label: str, count: int = 1):
    connection = await connect(codec, runtime)
    try:
        await exchange(connection, label, count)
    finally:
        await connection.disconnect()


async def expect_rejected(codec, runtime: SpikeRuntime, secret: str, label: str):
    connection = new_connection(codec, runtime, secret)
    try:
        await asyncio.wait_for(connection.connect(timeout=5), 8)
        try:
            await exchange(connection, label)
        except (ConnectionError, asyncio.IncompleteReadError, asyncio.TimeoutError):
            return
        raise AssertionError(f"{label}: rejected connection relayed data")
    except (ConnectionError, asyncio.IncompleteReadError, asyncio.TimeoutError):
        return
    finally:
        await connection.disconnect()


async def smoke(spike: str):
    with tempfile.TemporaryDirectory(prefix="spike-mtproto-reference-") as temp:
        root = Path(temp)
        ipv4 = FakeDc("127.0.0.1", socket.AF_INET)
        ipv6 = FakeDc("::1", socket.AF_INET6)
        await ipv4.start()
        await ipv6.start()
        classic = SpikeRuntime(root, spike, "classic-ipv4", CLASSIC_SECRET, ipv4, False, True)
        padded = SpikeRuntime(root, spike, "padded-ipv6", PADDED_SECRET, ipv6, True)
        await classic.start()
        await padded.start()
        try:
            before = ipv4.connections
            await expect_rejected(
                ConnectionTcpMTProxyAbridged, classic, WRONG_SECRET, "wrong secret"
            )
            if ipv4.connections != before:
                raise AssertionError("wrong secret reached the fake DC")

            await expect_rejected(
                ConnectionTcpMTProxyAbridged,
                classic,
                CLASSIC_SECRET,
                "failed first endpoint",
            )
            await connect_exchange(
                ConnectionTcpMTProxyAbridged, classic, "abridged failover", 3
            )
            await connect_exchange(
                ConnectionTcpMTProxyIntermediate, classic, "intermediate", 3
            )
            await connect_exchange(
                ConnectionTcpMTProxyAbridged, classic, "abridged reconnect", 3
            )
            await connect_exchange(
                ConnectionTcpMTProxyRandomizedIntermediate,
                padded,
                "randomized intermediate IPv6",
                3,
            )
            if ipv4.tags != {"abridged", "intermediate"}:
                raise AssertionError(f"unexpected IPv4 codec coverage: {ipv4.tags}")
            if ipv6.tags != {"randomized-intermediate"}:
                raise AssertionError(f"unexpected IPv6 codec coverage: {ipv6.tags}")
        finally:
            await padded.close()
            await classic.close()
            await ipv6.close()
            await ipv4.close()


def env_int(name: str, default: int) -> int:
    return max(0, int(os.environ.get(name, default)))


async def workload_batch(classic, padded, iteration: int, concurrency: int):
    codecs = [
        (ConnectionTcpMTProxyAbridged, classic),
        (ConnectionTcpMTProxyIntermediate, classic),
        (ConnectionTcpMTProxyRandomizedIntermediate, padded),
    ]
    tasks = []
    for operation in range(max(1, concurrency)):
        codec, runtime = codecs[operation % len(codecs)]
        tasks.append(
            connect_exchange(codec, runtime, f"endurance {iteration}/{operation}")
        )
    await asyncio.gather(*tasks)


async def run_phase(classic, padded, persistent, duration: int | None, iterations: int, concurrency: int):
    started = time.monotonic()
    completed = 0
    while True:
        if completed > 0:
            if duration is not None and time.monotonic() - started >= duration:
                break
            if duration is None and completed >= iterations:
                break
        await asyncio.gather(
            exchange(persistent[0], f"persistent classic {completed}"),
            exchange(persistent[1], f"persistent padded {completed}"),
            workload_batch(classic, padded, completed, concurrency),
        )
        completed += 1
    return completed


async def touch_marker(name: str, settle_seconds: int):
    marker = os.environ.get(name)
    if not marker:
        return
    Path(marker).touch()
    if settle_seconds:
        await asyncio.sleep(settle_seconds)


async def endurance(spike: str):
    with tempfile.TemporaryDirectory(prefix="spike-mtproto-endurance-") as temp:
        root = Path(temp)
        ipv4 = FakeDc("127.0.0.1", socket.AF_INET)
        ipv6 = FakeDc("::1", socket.AF_INET6)
        await ipv4.start()
        await ipv6.start()
        classic = SpikeRuntime(root, spike, "classic-ipv4", CLASSIC_SECRET, ipv4, False)
        padded = SpikeRuntime(root, spike, "padded-ipv6", PADDED_SECRET, ipv6, True)
        await classic.start()
        await padded.start()
        persistent = [
            await connect(ConnectionTcpMTProxyAbridged, classic),
            await connect(ConnectionTcpMTProxyRandomizedIntermediate, padded),
        ]
        try:
            concurrency = max(1, env_int("SPIKE_INTEROP_SOAK_CONCURRENCY", 4))
            iterations = max(1, env_int("SPIKE_INTEROP_SOAK_ITERATIONS", 3))
            warmup = env_int("SPIKE_INTEROP_SOAK_WARMUP_SECONDS", 0)
            duration_value = env_int("SPIKE_INTEROP_SOAK_DURATION_SECONDS", 0)
            duration = duration_value if duration_value > 0 else None
            settle = env_int("SPIKE_INTEROP_SOAK_SETTLE_SECONDS", 1)
            if warmup:
                await run_phase(classic, padded, persistent, warmup, iterations, concurrency)
            else:
                await workload_batch(classic, padded, 0, concurrency)
            await touch_marker("SPIKE_INTEROP_SOAK_BASELINE_MARKER", settle)
            completed = await run_phase(
                classic, padded, persistent, duration, iterations, concurrency
            )
            await touch_marker("SPIKE_INTEROP_SOAK_FINAL_MARKER", settle)
            print(f"completed endurance batches: {completed}")
        finally:
            await asyncio.gather(
                *(connection.disconnect() for connection in persistent),
                return_exceptions=True,
            )
            await padded.close()
            await classic.close()
            await ipv6.close()
            await ipv4.close()


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("smoke", "endurance"), required=True)
    parser.add_argument("--spike", required=True)
    args = parser.parse_args()
    if telethon.__version__ != TELETHON_VERSION:
        raise AssertionError(
            f"expected Telethon {TELETHON_VERSION}, got {telethon.__version__}"
        )
    if args.mode == "smoke":
        await smoke(args.spike)
    else:
        await endurance(args.spike)
    print(f"Telethon {telethon.__version__} MTProto {args.mode} passed")


if __name__ == "__main__":
    asyncio.run(main())
