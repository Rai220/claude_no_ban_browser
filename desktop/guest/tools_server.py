"""Local MCP stdio adapter. Only the typed calls below cross the guest boundary."""
import asyncio
import contextlib
import json
import os
from pathlib import Path
import secrets
import socket
import stat
import sys

SOCKET = '/tmp/claude-us-tools.sock'
REQUEST = 2 * 1024 * 1024
RESPONSE = 8 * 1024 * 1024
TIMEOUT = 75
SERVER = 'claude-us-tools'
COMMAND = {'command': '/usr/bin/python3', 'args': ['-I', '/opt/tools_server.py']}
VERSIONS = ('2024-11-05', '2025-03-26', '2025-06-18', '2025-11-25')

PATH = {'type': 'string', 'description': 'Path relative to the folder selected by the user.'}
PIXEL = {'type': 'integer', 'minimum': 0}
TAB = 'Only the explicitly shared current minibrowser tab in this profile. '
FOLDER = 'Only the folder explicitly selected by the user for this session. '


def tool(name, description, **properties):
    schema = {'type': 'object', 'properties': properties, 'additionalProperties': False,
              'required': [k for k, v in properties.items() if 'default' not in v]}
    return {'name': name, 'description': description, 'inputSchema': schema}


TOOLS = [
    tool('folder_list', FOLDER + 'List a directory.', path={**PATH, 'default': '.'}),
    tool('folder_read', FOLDER + 'Read a UTF-8 text file of at most 1 MiB.', path=PATH),
    tool('folder_write', FOLDER + 'Write a UTF-8 text file of at most 1 MiB. '
         'Only .txt, .md, .csv and .tsv. Requires a separate grant and confirmation for each write.', path=PATH, text={'type': 'string'}),
    tool('mac_view', 'Ask the user for a snapshot of a Mac display selected for this profile. '
         'Each frame requires a native preview and confirmation. No background recording.'),
    tool('tab_view', TAB + 'View the web page. Other windows and the Mac desktop are excluded.'),
    tool('tab_click', TAB + 'Click a labeled button outside forms at coordinates from the latest page image. User confirmation required.', x=PIXEL, y=PIXEL),
    tool('tab_scroll', TAB + 'Scroll vertically in pixels. Positive values scroll down.',
         dy={'type': 'integer'}),
]


def encode(obj, limit):
    line = json.dumps(obj, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode() + b'\n'
    if len(line) > limit:
        raise ValueError()
    return line


def request(obj):
    if not isinstance(obj, dict):
        raise ValueError()
    name = obj.get('name')
    schema = next((t['inputSchema'] for t in TOOLS if t['name'] == name), None)
    args = obj.get('arguments', {})
    if not schema or not isinstance(args, dict) or not set(schema['required']) <= args.keys():
        raise ValueError()
    for key, value in args.items():
        spec = schema['properties'].get(key)
        if not spec:
            raise ValueError()
        if spec['type'] == 'integer':
            if type(value) is not int or not spec.get('minimum', -2**31) <= value < 2**31:
                raise ValueError()
        elif not isinstance(value, str) or len(value.encode()) > 1024 * 1024:
            raise ValueError()
    if name == 'folder_list' and not args:
        args = {'path': '.'}
    return encode({'name': name, 'arguments': args}, REQUEST)


def failure(text='Local tool unavailable. Check sharing permissions and tunnel status.'):
    return {'isError': True, 'content': [{'type': 'text', 'text': text}]}


def result(line):
    if not line.endswith(b'\n') or len(line) > RESPONSE:
        raise ValueError()
    obj = json.loads(line)
    if not isinstance(obj, dict):
        raise ValueError()
    if isinstance(obj.get('error'), str):
        return failure(obj['error'])
    content = obj.get('content')
    if not isinstance(content, list) or not content:
        raise ValueError()
    clean = []
    for part in content:
        if not isinstance(part, dict):
            raise ValueError()
        if part.get('type') == 'text' and isinstance(part.get('text'), str):
            clean.append({'type': 'text', 'text': part['text']})
        elif (part.get('type') == 'image' and part.get('mimeType') in ('image/png', 'image/jpeg')
              and isinstance(part.get('data'), str)):
            clean.append({'type': 'image', 'mimeType': part['mimeType'], 'data': part['data']})
        else:
            raise ValueError()
    return {'content': clean}


async def pipes(limit):
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader(limit=limit)
    await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin.buffer)
    tx, protocol = await loop.connect_write_pipe(asyncio.streams.FlowControlMixin, sys.stdout.buffer)
    return reader, asyncio.StreamWriter(tx, protocol, None, loop)


async def send(writer, line):
    writer.write(line)
    await writer.drain()


async def relay():
    # One in-flight operation. A late response cannot be consumed by another client.
    reader, writer = await pipes(RESPONSE)
    loop = asyncio.get_running_loop()
    os.umask(0o077)
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(SOCKET)
        os.chmod(SOCKET, 0o600)
        server.listen(4)
        server.setblocking(False)
        try:
            await send(writer, b'READY\n')
            while True:
                # Also terminate promptly when the host closes its pipe while idle.
                accept = asyncio.create_task(loop.sock_accept(server))
                idle = asyncio.create_task(reader.read(1))
                await asyncio.wait((accept, idle), return_when=asyncio.FIRST_COMPLETED)
                if idle.done():
                    if accept.done():
                        accept.result()[0].close()
                    else:
                        accept.cancel()
                    return
                idle.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await idle
                conn, _ = accept.result()
                src, dst = await asyncio.open_unix_connection(sock=conn, limit=REQUEST)
                try:
                    try:
                        raw = await asyncio.wait_for(src.readline(), 5)
                        if len(raw) > REQUEST or not raw.endswith(b'\n'):
                            continue
                        payload = request(json.loads(raw))
                    except (OSError, ValueError, RecursionError, asyncio.TimeoutError):
                        continue
                    await asyncio.wait_for(send(writer, payload), 5)
                    # Drain even after the client cancelled. Do not retry a write or click.
                    reply = await asyncio.wait_for(reader.readline(), TIMEOUT)
                    if len(reply) > RESPONSE or not reply.endswith(b'\n'):
                        return
                    with contextlib.suppress(OSError, asyncio.TimeoutError):
                        await asyncio.wait_for(send(dst, reply), 5)
                finally:
                    dst.close()
        finally:
            with contextlib.suppress(OSError):
                os.unlink(SOCKET)


async def call(payload):
    info = os.lstat(SOCKET)
    if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600):
        raise ValueError()
    reader, writer = await asyncio.open_unix_connection(SOCKET, limit=RESPONSE)
    try:
        await send(writer, payload)
        return result(await reader.readline())
    finally:
        writer.close()


async def serve():
    reader, writer = await pipes(REQUEST)
    pending = {}
    serial = asyncio.Lock()

    async def serial_call(payload):
        async with serial:
            return await call(payload)

    async def respond(ident, data=None, code=None, message='Invalid request'):
        obj = {'jsonrpc': '2.0', 'id': ident}
        if code is None:
            obj['result'] = data
        else:
            obj['error'] = {'code': code, 'message': message}
        try:
            line = encode(obj, RESPONSE)
        except ValueError:
            line = encode({'jsonrpc': '2.0', 'id': ident, 'result': failure()}, RESPONSE)
        await send(writer, line)

    async def invoke(ident, payload):
        try:
            try:
                data = await asyncio.wait_for(serial_call(payload), TIMEOUT)
            except (OSError, ValueError, RecursionError, asyncio.TimeoutError):
                data = failure()
            await respond(ident, data)
        finally:
            if pending.get(ident) is asyncio.current_task():
                pending.pop(ident, None)

    try:
        while True:
            line = await reader.readline()
            if not line or len(line) > REQUEST or not line.endswith(b'\n'):
                return
            try:
                obj = json.loads(line)
            except (ValueError, RecursionError):
                await respond(None, code=-32700, message='Parse error')
                continue
            if (not isinstance(obj, dict) or obj.get('jsonrpc') != '2.0'
                    or not isinstance(obj.get('method'), str)):
                await respond(None, code=-32600)
                continue
            method, params = obj['method'], obj.get('params', {})
            if 'id' not in obj:
                if method == 'notifications/cancelled' and isinstance(params, dict):
                    token = params.get('requestId')
                    if type(token) in (str, int) and token in pending:
                        pending.pop(token).cancel()
                continue
            ident = obj['id']
            if type(ident) not in (str, int) or ident in pending:
                await respond(None, code=-32600)
                continue
            if not isinstance(params, dict):
                await respond(ident, code=-32602, message='Invalid params')
            elif method == 'initialize':
                version = params.get('protocolVersion')
                await respond(ident, {'protocolVersion': version if version in VERSIONS else VERSIONS[-1],
                                      'capabilities': {'tools': {'listChanged': False}},
                                      'serverInfo': {'name': SERVER, 'version': '1.0.0'}})
            elif method == 'ping':
                await respond(ident, {})
            elif method == 'tools/list':
                await respond(ident, {'tools': TOOLS})
            elif method == 'tools/call':
                try:
                    payload = request(params)
                except ValueError:
                    await respond(ident, code=-32602, message='Invalid tool or arguments')
                    continue
                if len(pending) >= 8:
                    await respond(ident, failure('Too many concurrent tool calls.'))
                else:
                    pending[ident] = asyncio.create_task(invoke(ident, payload))
            else:
                await respond(ident, code=-32601, message='Method not found')
    finally:
        for task in list(pending.values()):
            task.cancel()


def unique_keys(items):
    data = dict(items)
    if len(data) != len(items):
        raise ValueError()
    return data


def configure(home):
    """Update only the guest's local server entry, preserving all other preferences."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open(home, flags)
    name = 'claude_desktop_config.json'
    try:
        for child in ('.config', 'Claude'):
            with contextlib.suppress(FileExistsError):
                os.mkdir(child, 0o700, dir_fd=directory)
            next_dir = os.open(child, flags, dir_fd=directory)
            os.close(directory)
            directory = next_dir
        try:
            meta = os.stat(name, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            meta = None
            obj = {}
        else:
            if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or meta.st_size > RESPONSE:
                raise ValueError()
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            with os.fdopen(fd, 'rb') as handle:
                if not os.path.samestat(meta, os.fstat(handle.fileno())):
                    raise ValueError()
                obj = json.load(handle, object_pairs_hook=unique_keys)
        if not isinstance(obj, dict) or not isinstance(obj.setdefault('mcpServers', {}), dict):
            raise ValueError()
        servers = obj['mcpServers']
        if SERVER in servers:
            if servers[SERVER] != COMMAND:
                raise ValueError()
            return
        servers[SERVER] = COMMAND
        raw = encode(obj, RESPONSE)
        tmp = '.tools-' + secrets.token_hex(12)
        fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY,
                     0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, 'wb') as out:
                out.write(raw)
                out.flush()
                os.fsync(out.fileno())
            try:
                current = os.stat(name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                current = None
            if (current is None) != (meta is None):
                raise ValueError()
            if meta and (not os.path.samestat(meta, current) or meta.st_ctime_ns != current.st_ctime_ns):
                raise ValueError()
            os.replace(tmp, name, src_dir_fd=directory, dst_dir_fd=directory)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp, dir_fd=directory)
    finally:
        os.close(directory)


def main():
    if sys.argv[1:] == ['configure']:
        if (sys.platform != 'linux' or not Path('/run/.containerenv').is_file()
                or Path.home() != Path('/home/claude') or os.geteuid() != 1000):
            return 1
        configure(Path.home())
    elif sys.argv[1:] == ['relay']:
        asyncio.run(relay())
    elif not sys.argv[1:]:
        asyncio.run(serve())
    else:
        return 2
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, RecursionError, asyncio.TimeoutError):
        sys.exit(1)
