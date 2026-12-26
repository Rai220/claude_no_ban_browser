"""macOS: SSH packets without a trailing newline must arrive before EOF."""
import select
import socket
import subprocess
import sys
from pathlib import Path


def test(binary):
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        listener.settimeout(4)
        args = [binary, '--ssh-transport', '127.0.0.1', str(listener.getsockname()[1]), 'lo0']
        with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0) as proc:
            try:
                peer, _ = listener.accept()
                with peer:
                    peer.settimeout(3)
                    for packet in (b'plain\n', b'\x00\x00\x80abc', b'last'):
                        peer.sendall(packet)
                        if not select.select([proc.stdout], [], [], 2)[0]:
                            raise AssertionError('buffered data before EOF')
                        assert proc.stdout.read(len(packet)) == packet
                        proc.stdin.write(packet)
                        assert peer.recv(len(packet), socket.MSG_WAITALL) == packet
            finally:
                proc.terminate()
                proc.wait(timeout=5)
    print('PASS: loopback SSH transport forwards binary chunks in both directions before EOF')


if __name__ == '__main__':
    test(Path(sys.argv[1]).resolve())
