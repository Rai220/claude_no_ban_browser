"""CONNECT over a single podman exec -i pipe. Run as a script only inside the guest."""
import asyncio
import contextlib
import ipaddress
import os
import threading
import re
import socket
import struct
import sys
import time

# Only the guest initiates streams. The high bit marks a CONNECT request.
# A zero payload closes a stream. Frames never contain host commands.
HEADER = struct.Struct("!II")
OPEN = 1 << 31
BLOCK = 32768
LIMIT = 128
# Acknowledge batches after writing them, not merely after reading the pipe.
# Each direction starts with two batches of credit (at most 512 KiB).
ACK = 0xffffffff
BATCH = 8
OK = b"HTTP/1.1 200 Connection Established\r\n\r\n"
FAIL = b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"
BAD = b"HTTP/1.1 400 CONNECT required\r\nConnection: close\r\n\r\n"


# Decide from the CONNECT authority *before* resolving it. A protected host
# always goes to SSH by name, even when its tunnel is unavailable.
SSH_DOMAINS = (
    'claude.ai', 'claude.com', 'claude.dev', 'claude.site', 'claudeusercontent.com',
    'claudeusercontent.net', 'claudemcpcontent.com', 'anthropic.com', 'anthropic.ai',
    'anthropicusercontent.com',
)
BLOCKED_DOMAINS = (
    'localhost', 'local', 'localdomain', 'lan', 'internal', 'home', 'corp', 'arpa',
    'onion', 'invalid', 'test',
    # Block dedicated location services; general-purpose Google APIs are public.
    'geolocation.googleapis.com', 'location.googleapis.com',
    'location.services.mozilla.com', 'location.apple.com', 'gs-loc.apple.com',
)
LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')


def route(host):
    if not isinstance(host, str) or not host.isascii():
        return 'blocked'
    host = host.lower().removesuffix('.')
    if not 1 <= len(host) <= 253:
        return 'blocked'
    parts = host.split('.')
    # A real DNS suffix rules out IP literals, short/hex/octal IPv4 spellings,
    # search-list aliases, and zone-scoped IPv6 addresses.
    if (len(parts) < 2 or not all(LABEL.fullmatch(label) for label in parts)
            or not (parts[-1].isalpha() or parts[-1].startswith('xn--'))):
        return 'blocked'
    if any(host == suffix or host.endswith('.' + suffix) for suffix in BLOCKED_DOMAINS):
        return 'blocked'
    if any(host == suffix or host.endswith('.' + suffix) for suffix in SSH_DOMAINS):
        return 'ssh'
    return 'direct'


def public_addresses(host, port):
    # Query an absolute DNS name once. Reject mixed public/private answers;
    # the connect call below must use precisely the vetted numeric address.
    results = socket.getaddrinfo(host + '.', port, socket.AF_UNSPEC, socket.SOCK_STREAM,
                                 socket.IPPROTO_TCP, socket.AI_CANONNAME)
    addresses = []
    for family, _, _, canonical, target in results:
        ip = ipaddress.ip_address(target[0])
        if (family not in (socket.AF_INET, socket.AF_INET6)
                or canonical and route(canonical) != 'direct'
                or not ip.is_global or ip.is_multicast or ip.is_reserved
                or (ip.version == 6 and (ip.ipv4_mapped or ip.sixtofour or ip.teredo
                                         or ip.scope_id or ip.is_site_local or target[3]))):
            raise OSError('Non-public destination')
        addresses.append((family, (str(ip), port)))
    return addresses


def connect(tunnel, host, port, *, ssh_only=False):
    via = route(host)
    if via == 'blocked':
        raise ValueError('Blocked destination')
    host = host.lower().removesuffix('.')
    if ssh_only or via == 'ssh':
        return socks(tunnel, host, port)

    deadline = time.monotonic() + 20
    for family, target in public_addresses(host, port):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.settimeout(min(5, remaining))
            sock.connect(target)
            sock.setblocking(False)
            return sock
        except OSError:
            sock.close()
    raise OSError('Direct connection failed')


def destination(line):
    m = re.fullmatch(rb"CONNECT (\[[0-9a-fA-F:.]+\]|[a-zA-Z0-9_.-]{1,253}):([0-9]{1,5}) HTTP/1\.[01]", line)
    if not m or not 1 <= int(m[2]) <= 65535:
        raise ValueError("invalid CONNECT")
    host = m[1].decode("ascii")
    if host.startswith("["):
        host = str(ipaddress.IPv6Address(host[1:-1]))
    return host, int(m[2])


def socks(tunnel, host, port):
    """Ask the selected minibrowser SSH tunnel to resolve and connect."""
    s = tunnel.connect()
    def read(n):
        data = bytearray()
        while len(data) < n:
            chunk = s.recv(n - len(data))
            if not chunk:
                raise OSError("SSH disconnected")
            data.extend(chunk)
        return data
    try:
        s.settimeout(20)
        s.sendall(b"\x05\x01\x00")
        if read(2) != b"\x05\x00":
            raise OSError("SOCKS greeting failed")
        name = host.encode("ascii")
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + struct.pack("!H", port))
        reply = read(4)
        if reply[:3] != b"\x05\x00\x00":
            raise OSError("SOCKS CONNECT failed")
        read(({1: 4, 4: 16}[reply[3]] if reply[3] != 3 else read(1)[0]) + 2)
        s.setblocking(False)
        return s
    except BaseException:
        s.close()
        raise


class Link(asyncio.Protocol):
    def __init__(self, tunnel, on_connect, *, ssh_only=False):
        self.ssh_only = ssh_only
        self.tunnel = tunnel
        self.on_connect = on_connect
        self.streams = {}
        self.next_id = 0

    def pause_writing(self):
        self.writable.clear()

    def resume_writing(self):
        self.writable.set()

    def connection_lost(self, exc):
        self.source.feed_eof()
        self.writable.set()

    async def send(self, channel, data):
        await self.writable.wait()
        if self.out.is_closing():
            raise BrokenPipeError()
        if data is None:
            self.out.write(HEADER.pack(channel, ACK))
        else:
            self.out.write(HEADER.pack(channel, len(data)) + data)
        if isinstance(self.out, asyncio.StreamWriter):
            await self.out.drain()

    async def relay(self, channel, queue, credits, reader, writer):
        async def transmit():
            while True:
                data = await reader.read(BLOCK)
                if not data:
                    return
                await credits.acquire()
                await self.send(channel, data)

        async def receive():
            count = 0
            while True:
                data = await queue.get()
                if not data:
                    return
                writer.write(data)
                await asyncio.wait_for(writer.drain(), 60)
                count += 1
                if count == BATCH:
                    await self.send(channel, None)
                    count = 0

        tasks = [asyncio.create_task(fn()) for fn in (transmit, receive)]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def session(self, channel, queue, credits, request=None, reader=None, writer=None):
        try:
            if self.tunnel is None:
                headers = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15)
                line = headers.split(b"\r\n", 1)[0]
                destination(line)
                await self.send(channel | OPEN, line)
            else:
                try:
                    host, port = destination(request)
                    s = await asyncio.to_thread(connect, self.tunnel, host, port, ssh_only=self.ssh_only)
                    reader, writer = await asyncio.open_connection(sock=s)
                    self.on_connect(host.lower().removesuffix('.'), port)
                except (ValueError, OSError, KeyError, RuntimeError):
                    await self.send(channel, FAIL)
                    return
                await credits.acquire()
                await self.send(channel, OK)
            await self.relay(channel, queue, credits, reader, writer)
        except (ValueError, asyncio.LimitOverrunError):
            if self.tunnel is None:
                writer.write(BAD)
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            pass
        finally:
            self.streams.pop(channel, None)
            if writer:
                writer.close()
            with contextlib.suppress(OSError):
                await self.send(channel, b"")

    def start(self, channel, **kwargs):
        queue = asyncio.Queue(maxsize=BATCH * 2 + 1)
        credits = asyncio.BoundedSemaphore(BATCH * 2)
        task = asyncio.create_task(self.session(channel, queue, credits, **kwargs))
        self.streams[channel] = queue, task, credits

    def accept(self, reader, writer):
        if len(self.streams) >= LIMIT:
            writer.write(FAIL)
            writer.close()
            return
        self.next_id = self.next_id % (OPEN - 1) + 1
        self.start(self.next_id, reader=reader, writer=writer)

    async def run(self, src, dst, peer=None):
        self.writable = asyncio.Event()
        self.writable.set()
        self.source = asyncio.StreamReader()

        loop = asyncio.get_running_loop()
        if peer is not None:
            incoming = None
            self.source, self.out = await asyncio.open_connection(sock=peer)
        else:
            incoming, _ = await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(self.source), src)
            self.out, _ = await loop.connect_write_pipe(lambda: self, dst)
        listener = None
        try:
            if self.tunnel is None:
                listener = await asyncio.start_server(self.accept, "127.0.0.1", 17841, limit=BLOCK)
            while True:
                channel, n = HEADER.unpack(await self.source.readexactly(HEADER.size))
                if n == ACK:
                    if channel in self.streams:
                        credits = self.streams[channel][2]
                        for _ in range(BATCH):
                            credits.release()
                    continue
                if n > BLOCK:
                    raise ValueError("invalid frame")
                data = await self.source.readexactly(n)
                if channel & OPEN:
                    channel ^= OPEN
                    if self.tunnel is None or channel in self.streams or not channel:
                        raise ValueError("invalid open")
                    if len(self.streams) >= LIMIT:
                        await self.send(channel, b"")
                    else:
                        self.start(channel, request=data)
                elif channel in self.streams:
                    queue, task, _ = self.streams[channel]
                    try:
                        queue.put_nowait(data)
                    except asyncio.QueueFull:
                        # One stalled client must not exhaust memory or stall other streams.
                        task.cancel()
        except (asyncio.IncompleteReadError, OSError):
            pass
        finally:
            if listener:
                listener.close()
            if incoming:
                incoming.close()
            self.out.close()


@contextlib.contextmanager
def pipe_socket(proc):
    """Adapt anonymous child pipes to a socket for Windows select and asyncio."""
    local, remote = socket.socketpair()

    def from_child():
        try:
            while data := os.read(proc.stdout.fileno(), 65536):
                remote.sendall(data)
        except (OSError, ValueError):
            pass
        finally:
            with contextlib.suppress(OSError):
                remote.shutdown(socket.SHUT_WR)

    def to_child():
        try:
            while data := remote.recv(65536):
                pending = memoryview(data)
                while pending:
                    n = os.write(proc.stdin.fileno(), pending)
                    if not n:
                        return
                    pending = pending[n:]
        except (OSError, ValueError):
            pass
        finally:
            with contextlib.suppress(OSError):
                proc.stdin.close()
            with contextlib.suppress(OSError):
                remote.shutdown(socket.SHUT_RDWR)

    for fn in (from_child, to_child):
        threading.Thread(target=fn, daemon=True).start()
    try:
        yield local
    finally:
        for sock in (local, remote):
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
            sock.close()


def serve(proc, tunnel, on_connect, *, ssh_only=False):
    if tunnel is None:
        raise ValueError("SSH tunnel required")
    link = Link(tunnel, on_connect, ssh_only=ssh_only)
    if sys.platform == 'win32':
        with pipe_socket(proc) as peer:
            asyncio.run(link.run(None, None, peer))
    else:
        asyncio.run(link.run(proc.stdout, proc.stdin))


if __name__ == "__main__":
    asyncio.run(Link(None, None).run(sys.stdin.buffer, sys.stdout.buffer))
