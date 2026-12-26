"""CONNECT over a single podman exec -i pipe. Run as a script only inside the guest."""
import asyncio
import contextlib
import ipaddress
import re
import struct
import sys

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
FAIL = b"HTTP/1.1 502 Tunnel unavailable\r\nConnection: close\r\n\r\n"
BAD = b"HTTP/1.1 400 CONNECT required\r\nConnection: close\r\n\r\n"


def destination(line):
    m = re.fullmatch(rb"CONNECT (\[[0-9a-fA-F:.]+\]|[a-zA-Z0-9_.-]{1,253}):([0-9]{1,5}) HTTP/1\.[01]", line)
    if not m or not 1 <= int(m[2]) <= 65535:
        raise ValueError("invalid CONNECT")
    host = m[1].decode("ascii")
    if host.startswith("["):
        host = str(ipaddress.IPv6Address(host[1:-1]))
    return host, int(m[2])


def socks(tunnel, host, port):
    """The sole uplink: a socket from claude_us. Pass the name to SSH unchanged."""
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
    def __init__(self, tunnel, on_connect):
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
                    s = await asyncio.to_thread(socks, self.tunnel, host, port)
                    reader, writer = await asyncio.open_connection(sock=s)
                    self.on_connect(host, port)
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

    async def run(self, src, dst):
        self.writable = asyncio.Event()
        self.writable.set()
        self.source = asyncio.StreamReader()

        loop = asyncio.get_running_loop()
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
            incoming.close()
            self.out.close()


def serve(proc, tunnel, on_connect):
    if tunnel is None:
        raise ValueError("SSH tunnel required")
    asyncio.run(Link(tunnel, on_connect).run(proc.stdout, proc.stdin))


if __name__ == "__main__":
    asyncio.run(Link(None, None).run(sys.stdin.buffer, sys.stdout.buffer))
