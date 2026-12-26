"""Offline assertions for the CONNECT authority, DNS and tunnel dispatch."""
import asyncio
import socket
import unittest
from unittest.mock import AsyncMock, Mock, patch

import bridge


def answer(ip, canonical=''):
    ipv6 = ':' in ip
    return (socket.AF_INET6 if ipv6 else socket.AF_INET, socket.SOCK_STREAM,
            socket.IPPROTO_TCP, canonical, (ip, 443, 0, 0) if ipv6 else (ip, 443))


class Routes(unittest.TestCase):
    def test_label_boundaries(self):
        for suffix in bridge.SSH_DOMAINS:
            for name in (suffix, 'A.B.' + suffix.upper() + '.'):
                self.assertEqual(bridge.route(name), 'ssh', name)
            for name in ('not' + suffix, suffix + '.example.org'):
                self.assertEqual(bridge.route(name), 'direct', name)
        for host in ('api.anthropic.com', 'downloads.claude.ai', 'assets-proxy.anthropic.com',
                     'platform.claude.com', 'www.claudeusercontent.com', 'x.claudemcpcontent.com'):
            self.assertEqual(bridge.route(host), 'ssh')
        for host in ('example.com', 'accounts.google.com', 'api.hcaptcha.com', 'www.googleapis.com', 'cdn.example.org.'):
            self.assertEqual(bridge.route(host), 'direct')

    def test_malformed_literals_local_and_location_never_dial(self):
        tunnel = Mock()
        with patch.object(socket, 'getaddrinfo') as dns, patch.object(socket, 'socket') as dial:
            for host in ('', 'claude.ai..', 'claude.ai:443', 'x..anthropic.com', 'a@claude.ai',
                         '-x.net', '.net', 'a' * 64 + '.net', 'å.net', 'a.1', 'a.0x1',
                         '127.1', '0xff.0x00.0x00.0x01', '2130706433', '0177.0.0.1',
                         '8.8.8.8', '[::1]', '::1', '::ffff:8.8.8.8', 'localhost',
                         'foo.local', 'test.internal', 'name.home.arpa', 'location.googleapis.com',
                         'GEOLOCATION.googleapis.com.', 'location.apple.com', 'location.services.mozilla.com'):
                self.assertEqual(bridge.route(host), 'blocked', host)
                with self.assertRaises(ValueError):
                    bridge.connect(tunnel, host, 443)
            dns.assert_not_called()
            dial.assert_not_called()
            tunnel.connect.assert_not_called()

    def test_ssh_gets_dns_name_and_never_falls_back(self):
        tunnel = Mock()
        upstream = tunnel.connect.return_value
        upstream.recv.side_effect = [b'\x05\x00', b'\x05\x00\x00\x01', b'\x00' * 6]
        with patch.object(socket, 'getaddrinfo') as dns, patch.object(socket, 'socket') as dial:
            self.assertIs(bridge.connect(tunnel, 'API.Anthropic.Com.', 443), upstream)
            self.assertEqual(upstream.sendall.call_args.args[0],
                             b'\x05\x01\x00\x03\x11api.anthropic.com\x01\xbb')
            tunnel.connect.side_effect = OSError('offline')
            with self.assertRaises(OSError):
                bridge.connect(tunnel, 'claude.ai', 443)
            dns.assert_not_called()
            dial.assert_not_called()

    def test_direct_uses_single_dns_lookup_and_numeric_connect(self):
        tunnel = Mock()
        tunnel.connect.side_effect = AssertionError('unexpected SSH call')
        first, second = Mock(), Mock()
        first.connect.side_effect = OSError('no route')
        records = [answer('2606:4700:4700::1111'), answer('1.1.1.1')]
        with patch.object(socket, 'getaddrinfo', return_value=records) as dns, \
                patch.object(socket, 'socket', side_effect=[first, second]):
            self.assertIs(bridge.connect(tunnel, 'Example.org.', 443), second)
            dns.assert_called_once_with('example.org.', 443, socket.AF_UNSPEC, socket.SOCK_STREAM,
                                        socket.IPPROTO_TCP, socket.AI_CANONNAME)
            first.connect.assert_called_once_with(('2606:4700:4700::1111', 443))
            first.close.assert_called_once()
            second.connect.assert_called_once_with(('1.1.1.1', 443))
            second.setblocking.assert_called_once_with(False)

    def test_no_mixed_private_or_protected_aliases(self):
        tunnel = Mock()
        unsafe = [answer(ip) for ip in ('127.0.0.1', '169.254.169.254', '192.168.1.1',
                  '10.1.2.3', '172.21.1.1', '100.64.0.1', '224.0.0.1', '::1',
                  '::ffff:192.168.10.1', 'fc00::1', 'fe80::1', '2002:7f00:1::', 'ff02::1')]
        unsafe += [answer('1.1.1.1', 'claude.ai.'), answer('1.1.1.1', 'localhost')]
        with patch.object(socket, 'socket') as dial, patch.object(socket, 'getaddrinfo') as dns:
            for item in unsafe:
                dns.return_value = [answer('8.8.8.8'), item]
                with self.assertRaises(OSError):
                    bridge.connect(tunnel, 'example.com', 443)
            dial.assert_not_called()
            tunnel.connect.assert_not_called()


class Session(unittest.IsolatedAsyncioTestCase):
    async def test_channel_protocol_offline_and_live(self):
        tunnel, notify = Mock(), Mock()
        link = bridge.Link(tunnel, notify)
        link.send = AsyncMock()
        tunnel.connect.side_effect = OSError('offline')
        with patch.object(socket, 'getaddrinfo') as dns:
            await link.session(1, asyncio.Queue(), asyncio.Semaphore(16),
                               request=b'CONNECT claude.ai:443 HTTP/1.1')
            dns.assert_not_called()
            notify.assert_not_called()
            self.assertEqual([call.args for call in link.send.await_args_list],
                             [(1, bridge.FAIL), (1, b'')])

        link.send.reset_mock()
        client, peer = socket.socketpair()
        with client, peer, patch.object(bridge, 'connect', return_value=client) as dial:
            client.setblocking(False)
            peer.setblocking(False)
            queue = asyncio.Queue()
            queue.put_nowait(b'upstream')
            task = asyncio.create_task(link.session(2, queue, asyncio.Semaphore(16),
                                       request=b'CONNECT Other.Example.ORG.:443 HTTP/1.1'))
            loop = asyncio.get_running_loop()
            self.assertEqual(await asyncio.wait_for(loop.sock_recv(peer, 64), 3), b'upstream')
            await loop.sock_sendall(peer, b'downstream')
            peer.shutdown(socket.SHUT_WR)
            await asyncio.wait_for(task, 3)
            dial.assert_called_once_with(tunnel, 'Other.Example.ORG.', 443, ssh_only=False)
            notify.assert_called_once_with('other.example.org', 443)
            self.assertEqual([call.args for call in link.send.await_args_list],
                             [(2, bridge.OK), (2, b'downstream'), (2, b'')])


if __name__ == '__main__':
    unittest.main()
