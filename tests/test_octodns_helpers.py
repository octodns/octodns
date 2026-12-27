#
#
#

import socket
from asyncio import new_event_loop, run, sleep
from unittest import TestCase
from unittest.mock import MagicMock, patch

from helpers import socketpair_only
from pytest_socket import SocketBlockedError

# pytest-socket warns as it raises and warnings are errors here, so a blocked
# call surfaces as the warning
BLOCKED = (SocketBlockedError, UserWarning)


class TestSocketpairOnly(TestCase):
    def assertBlocked(self):
        with self.assertRaises(BLOCKED):
            socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        with self.assertRaises(BLOCKED):
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        with self.assertRaises(BLOCKED):
            socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        with self.assertRaises(BLOCKED):
            socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        with self.assertRaises(BLOCKED):
            socket.socket()
        with self.assertRaises(BLOCKED):
            socket.create_connection(('192.0.2.1', 53), timeout=0.1)
        with self.assertRaises(BLOCKED):
            socket.getaddrinfo('unit.tests', 53)
        with self.assertRaises(BLOCKED):
            socket.gethostbyname('unit.tests')

    def assertSocketpairBlocked(self):
        # the low-level pair is created before the blocked socket.socket is
        # reached and would be left unclosed, so it's stubbed out
        pair = (MagicMock(), MagicMock())
        with patch('_socket.socketpair', return_value=pair):
            with self.assertRaises(BLOCKED):
                socket.socketpair()

    def test_undecorated(self):
        # the baseline, without the decorator there's no socket pair either
        self.assertBlocked()
        self.assertSocketpairBlocked()

    @socketpair_only
    def test_socketpair(self):
        a, b = socket.socketpair()
        try:
            a.sendall(b'unit.tests')
            self.assertEqual(b'unit.tests', b.recv(16))
            # the ends are connected to each other and can't be pointed
            # anywhere else, an IP address isn't even a valid address for them
            with self.assertRaises(TypeError):
                a.connect(('192.0.2.1', 53))
            with self.assertRaises(TypeError):
                a.sendto(b'unit.tests', ('192.0.2.1', 53))
            with self.assertRaises(OSError):
                a.connect('/nonexistent/unit.tests')
            # and they can't accept connections
            with self.assertRaises(OSError):
                a.listen()
        finally:
            a.close()
            b.close()

    @socketpair_only
    def test_everything_else_blocked(self):
        self.assertBlocked()
        # still blocked after a pair has been created
        a, b = socket.socketpair()
        a.close()
        b.close()
        self.assertBlocked()

    @socketpair_only
    def test_event_loop(self):
        async def answer():
            await sleep(0)
            return 42

        self.assertEqual(42, run(answer()))

        loop = new_event_loop()
        try:
            self.assertEqual(42, loop.run_until_complete(answer()))
            # the loop can't be used to reach the network
            with self.assertRaises(BLOCKED):
                loop.run_until_complete(
                    loop.create_connection(lambda: None, '192.0.2.1', 53)
                )
            with self.assertRaises(BLOCKED):
                loop.run_until_complete(
                    loop.create_datagram_endpoint(
                        lambda: None, remote_addr=('192.0.2.1', 53)
                    )
                )
        finally:
            loop.close()

    def test_no_leak(self):
        calls = []

        @socketpair_only
        def passes(*args, **kwargs):
            calls.append((args, kwargs))
            for end in socket.socketpair():
                end.close()
            return 42

        @socketpair_only
        def fails():
            raise ValueError('boom')

        guarded = socket.socket
        socketpair = socket.socketpair

        self.assertEqual(42, passes(1, two=2))
        self.assertEqual([((1,), {'two': 2})], calls)
        self.assertEqual('passes', passes.__name__)
        with self.assertRaises(ValueError):
            fails()

        # everything is back as it was, whether the test passed or failed
        self.assertIs(guarded, socket.socket)
        self.assertIs(socketpair, socket.socketpair)
        self.assertBlocked()
        self.assertSocketpairBlocked()
