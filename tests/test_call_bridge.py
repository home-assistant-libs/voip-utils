"""Test the call bridge against simulated phones over UDP."""

from __future__ import annotations

import asyncio
import re
import socket
import struct
from typing import Any, Optional
from unittest.mock import Mock

import pytest

from voip_utils.call_bridge import CallBridge, CallBridgeError
from voip_utils.sip import SdpInfo, SipMessage, get_sip_endpoint
from voip_utils.voip import VoipDatagramProtocol

_CRLF = "\r\n"
_TIMEOUT = 5


class _Phone(asyncio.DatagramProtocol):
    """A SIP phone that answers, rejects or keeps ringing."""

    def __init__(self, payload_type: int, reject: Optional[int] = None) -> None:
        self.payload_type = payload_type
        self.reject = reject
        self.answer_on_invite = True
        self.transport: Any = None
        self.rtp: Any = None
        self.rtcp: Any = None
        self.rtp_received: asyncio.Queue[tuple[bytes, Any]] = asyncio.Queue()
        self.rtcp_received: asyncio.Queue[tuple[bytes, Any]] = asyncio.Queue()
        self.requests: dict[str, asyncio.Future[SipMessage]] = {}
        self.responses: asyncio.Queue[SipMessage] = asyncio.Queue()
        self.invite: Optional[SipMessage] = None
        self.bridge_addr: Any = None
        self.cseq = 1

    @property
    def sip_port(self) -> int:
        return self.transport.get_extra_info("sockname")[1]

    @property
    def rtp_port(self) -> int:
        return self.rtp.get_extra_info("sockname")[1]

    @property
    def offered_rtp_port(self) -> int:
        """The RTP port the bridge offered this phone."""
        assert self.invite is not None
        match = re.search(r"^m=audio (\d+) ", self.invite.body, re.MULTILINE)
        assert match is not None
        return int(match.group(1))

    def request(self, method: str) -> asyncio.Future[SipMessage]:
        loop = asyncio.get_running_loop()
        return self.requests.setdefault(method, loop.create_future())

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        message = SipMessage.parse_sip(data.decode())
        if message.method is None:
            self.responses.put_nowait(message)
            return
        method = message.method.upper()
        future = self.request(method)
        if not future.done():
            future.set_result(message)
        if method == "INVITE" and self.invite is None:
            self.invite = message
            self.bridge_addr = addr
            self._respond(message, "180 Ringing")
            if self.reject is not None:
                self._respond(message, f"{self.reject} Busy Here")
            elif self.answer_on_invite:
                self.answer()
        elif method in ("BYE", "CANCEL"):
            self._respond(message, "200 OK")
            if method == "CANCEL":
                self._respond(self.invite, "487 Request Terminated")

    def answer(self) -> None:
        sdp = _CRLF.join(
            [
                "v=0",
                "o=phone 1 1 IN IP4 127.0.0.1",
                "s=Talk",
                "c=IN IP4 127.0.0.1",
                "t=0 0",
                f"m=audio {self.rtp_port} RTP/AVP {self.payload_type} 101",
                f"a=rtpmap:{self.payload_type} opus/48000/2",
                "a=rtpmap:101 telephone-event/48000",
                "",
            ]
        )
        self._respond(self.invite, "200 OK", sdp)

    def _respond(self, request, status: str, body: str = "") -> None:
        headers = request.headers
        lines = [
            f"SIP/2.0 {status}",
            f"Via: {headers['via']}",
            f"From: {headers['from']}",
            f"To: {self._to(headers)}",
            f"Call-ID: {headers['call-id']}",
            f"CSeq: {headers['cseq']}",
            f"Contact: <sip:phone@127.0.0.1:{self.sip_port}>",
        ]
        if body:
            lines.append("Content-Type: application/sdp")
        lines += [f"Content-Length: {len(body)}", "", body]
        self.transport.sendto(_CRLF.join(lines).encode(), self.bridge_addr)

    @staticmethod
    def _to(headers) -> str:
        to = headers["to"]
        return to if "tag=" in to else f"{to};tag=phone"

    def send_in_dialog(self, method: str, body: str = "") -> None:
        """Send a request in the dialog that the bridge started."""
        assert self.invite is not None
        headers = self.invite.headers
        self.cseq += 1
        lines = [
            f"{method} sip:bridge@127.0.0.1 SIP/2.0",
            f"Via: SIP/2.0/UDP 127.0.0.1:{self.sip_port};branch=z9hG4bK{self.cseq}",
            f"From: {self._to(headers)}",
            f"To: {headers['from']}",
            f"Call-ID: {headers['call-id']}",
            f"CSeq: {self.cseq} {method}",
            f"Contact: <sip:phone@127.0.0.1:{self.sip_port}>",
        ]
        if body:
            lines.append("Content-Type: application/sdp")
        lines += [f"Content-Length: {len(body)}", "", body]
        self.transport.sendto(_CRLF.join(lines).encode(), self.bridge_addr)

    def send_rtp(self, payload_type: int, payload: bytes, marker: bool = False):
        header = struct.pack(
            ">BBHLL", 0x80, payload_type | (0x80 if marker else 0), 1, 2, 3
        )
        self.rtp.sendto(header + payload, ("127.0.0.1", self.offered_rtp_port))

    async def next_rtp(self) -> bytes:
        data, _ = await asyncio.wait_for(self.rtp_received.get(), _TIMEOUT)
        return data

    def close(self) -> None:
        self.transport.close()
        self.rtp.close()
        self.rtcp.close()


class _RtpReceiver(asyncio.DatagramProtocol):
    def __init__(self, queue: asyncio.Queue) -> None:
        self.queue = queue

    def datagram_received(self, data, addr):
        self.queue.put_nowait((data, addr))


async def _start_phone(protocol: VoipDatagramProtocol, payload_type: int) -> _Phone:
    loop = asyncio.get_running_loop()
    phone = _Phone(payload_type)
    await loop.create_datagram_endpoint(lambda: phone, local_addr=("127.0.0.1", 0))
    rtp, rtcp = protocol._allocate_rtp_sockets()  # pylint: disable=protected-access
    phone.rtp, _ = await loop.create_datagram_endpoint(
        lambda: _RtpReceiver(phone.rtp_received), sock=rtp
    )
    phone.rtcp, _ = await loop.create_datagram_endpoint(
        lambda: _RtpReceiver(phone.rtcp_received), sock=rtcp
    )
    return phone


class _Setup:
    def __init__(self, protocol, phone_a, phone_b, ordinary, on_ended) -> None:
        self.protocol = protocol
        self.phone_a = phone_a
        self.phone_b = phone_b
        self.ordinary = ordinary
        self.on_ended = on_ended

    def bridge(self, **kwargs) -> CallBridge:
        sip_port = self.protocol.transport.get_extra_info("sockname")[1]
        return CallBridge(
            self.protocol,
            get_sip_endpoint("127.0.0.1", port=sip_port, username="hass"),
            get_sip_endpoint("127.0.0.1", port=self.phone_a.sip_port, username="a"),
            get_sip_endpoint("127.0.0.1", port=self.phone_b.sip_port, username="b"),
            on_ended=self.on_ended,
            **kwargs,
        )

    def close(self) -> None:
        self.protocol.transport.close()
        self.phone_a.close()
        self.phone_b.close()


async def _setup() -> _Setup:
    # Records every use of the ordinary call handling
    ordinary = Mock()
    protocol = VoipDatagramProtocol(
        SdpInfo("hass", 1, "Talk", "1.0"), ordinary.protocol_factory
    )
    protocol.on_call = ordinary.on_call  # type: ignore[method-assign]
    protocol.on_hangup = ordinary.on_hangup  # type: ignore[method-assign]
    protocol.remote_hangup_callback = ordinary.remote_hangup_callback
    await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: protocol, local_addr=("127.0.0.1", 0)
    )
    return _Setup(
        protocol,
        await _start_phone(protocol, 96),
        await _start_phone(protocol, 123),
        ordinary,
        Mock(),
    )


def _run(test) -> None:
    async def run():
        setup = await _setup()
        try:
            await asyncio.wait_for(test(setup), _TIMEOUT * 2)
            # The ordinary call handling never sees the bridged calls
            assert not setup.ordinary.mock_calls
        finally:
            setup.close()

    asyncio.run(run())


def _ports_are_free(*rtp_ports: int) -> bool:
    for rtp_port in rtp_ports:
        for port in (rtp_port, rtp_port + 1):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                try:
                    sock.bind(("", port))
                except OSError:
                    return False
    return True


async def _no_more_rtp(*phones: _Phone) -> None:
    await asyncio.sleep(0.1)
    for phone in phones:
        assert phone.rtp_received.empty()


def test_audio_is_relayed_both_ways():
    """Each phone hears the other in the payload type it negotiated."""

    async def test(setup: _Setup):
        a, b = setup.phone_a, setup.phone_b
        bridge = setup.bridge()
        await bridge.start()
        assert bridge.is_connected
        assert a.offered_rtp_port != b.offered_rtp_port

        for sender, receiver in ((a, b), (b, a)):
            report = struct.pack(">BBHI", 0x80, 201, 1, sender.rtp_port)
            target = ("127.0.0.1", sender.offered_rtp_port + 1)
            sender.rtp.sendto(report + b"wrong source", target)
            sender.rtcp.sendto(report, target)
            received = await asyncio.wait_for(receiver.rtcp_received.get(), _TIMEOUT)
            assert received == (report, ("127.0.0.1", receiver.offered_rtp_port + 1))

        a.send_rtp(96, b"from a", marker=True)
        assert (
            await b.next_rtp()
            == struct.pack(">BBHLL", 0x80, 0x80 | 123, 1, 2, 3) + b"from a"
        )
        b.send_rtp(123, b"from b")
        assert (
            await a.next_rtp() == struct.pack(">BBHLL", 0x80, 96, 1, 2, 3) + b"from b"
        )

        # DTMF events and audio of another payload type are not relayed
        a.send_rtp(101, b"dtmf")
        a.send_rtp(123, b"wrong codec")
        # Neither is audio from an address that the answer did not give
        loop = asyncio.get_running_loop()
        intruder, _ = await loop.create_datagram_endpoint(
            asyncio.DatagramProtocol, local_addr=("127.0.0.1", 0)
        )
        intruder.sendto(
            struct.pack(">BBHLL", 0x80, 96, 1, 2, 3) + b"intruder",
            ("127.0.0.1", a.offered_rtp_port),
        )
        intruder.close()
        await _no_more_rtp(a, b)

        # A re-INVITE is refused instead of starting an Assist pipeline
        a.send_in_dialog("INVITE", a.invite.body)
        response = await asyncio.wait_for(a.responses.get(), _TIMEOUT)
        assert response.code == "488"
        b.send_rtp(123, b"still bridged")
        assert (await a.next_rtp()).endswith(b"still bridged")

        # When one phone hangs up, the other is hung up too
        a.send_in_dialog("BYE")
        await asyncio.wait_for(b.request("BYE"), _TIMEOUT)
        assert not bridge.is_connected
        setup.on_ended.assert_called_once_with()
        assert _ports_are_free(a.offered_rtp_port, b.offered_rtp_port)
        a.send_rtp(96, b"after hangup")
        await _no_more_rtp(b)

    _run(test)


def test_simultaneous_hangups_stay_in_the_bridge():
    """Both phones can send BYE before either receives the bridge's reply."""

    async def test(setup: _Setup):
        bridge = setup.bridge()
        await bridge.start()
        for phone in (setup.phone_a, setup.phone_b):
            phone.send_in_dialog("BYE")
        for phone in (setup.phone_a, setup.phone_b):
            reply = await asyncio.wait_for(phone.responses.get(), _TIMEOUT)
            assert reply.code == "200"
        setup.on_ended.assert_called_once_with()
        assert not bridge.is_connected

    _run(test)


def test_hang_up():
    """Hanging up the bridge ends both calls."""

    async def test(setup: _Setup):
        bridge = setup.bridge()
        await bridge.start()
        bridge.hang_up()
        bridge.hang_up()
        for phone in (setup.phone_a, setup.phone_b):
            await asyncio.wait_for(phone.request("BYE"), _TIMEOUT)
        setup.on_ended.assert_called_once_with()
        assert _ports_are_free(
            setup.phone_a.offered_rtp_port, setup.phone_b.offered_rtp_port
        )

    _run(test)


def test_rejected_call_cancels_the_other_call():
    """A rejection ends the ringing call to the other phone."""

    async def test(setup: _Setup):
        setup.phone_a.reject = 486
        setup.phone_b.answer_on_invite = False
        bridge = setup.bridge()
        with pytest.raises(CallBridgeError, match="rejected the call: 486"):
            await bridge.start()
        await asyncio.wait_for(setup.phone_b.request("CANCEL"), _TIMEOUT)
        assert "CANCEL" not in setup.phone_a.requests
        setup.on_ended.assert_not_called()
        assert _ports_are_free(
            setup.phone_a.offered_rtp_port, setup.phone_b.offered_rtp_port
        )

    _run(test)


def test_rejection_after_answer_hangs_up_the_answered_call():
    """The phone that already answered is hung up when the other one rejects."""

    async def test(setup: _Setup):
        setup.phone_b.answer_on_invite = False
        bridge = setup.bridge()
        start = asyncio.create_task(bridge.start())
        await asyncio.wait_for(setup.phone_a.request("ACK"), _TIMEOUT)
        await asyncio.wait_for(setup.phone_b.request("INVITE"), _TIMEOUT)
        # Audio is not relayed before both phones answer
        setup.phone_a.send_rtp(96, b"too early")
        await _no_more_rtp(setup.phone_b)

        setup.phone_b._respond(  # pylint: disable=protected-access
            setup.phone_b.invite, "603 Decline"
        )
        with pytest.raises(CallBridgeError, match="603"):
            await start
        await asyncio.wait_for(setup.phone_a.request("BYE"), _TIMEOUT)

    _run(test)


def test_unanswered_calls_time_out():
    """Calls that ring too long are cancelled."""

    async def test(setup: _Setup):
        setup.phone_a.answer_on_invite = False
        setup.phone_b.answer_on_invite = False
        bridge = setup.bridge(answer_timeout=0.2)
        with pytest.raises(CallBridgeError, match="not answered in time"):
            await bridge.start()
        for phone in (setup.phone_a, setup.phone_b):
            await asyncio.wait_for(phone.request("CANCEL"), _TIMEOUT)
        assert _ports_are_free(
            setup.phone_a.offered_rtp_port, setup.phone_b.offered_rtp_port
        )

        # A late answer is hung up rather than bridged
        setup.phone_a.answer()
        await asyncio.wait_for(setup.phone_a.request("BYE"), _TIMEOUT)

    _run(test)


def test_cancelling_start_ends_the_calls():
    """Cancelling start() while the phones ring cancels both calls."""

    async def test(setup: _Setup):
        setup.phone_a.answer_on_invite = False
        setup.phone_b.answer_on_invite = False
        start = asyncio.create_task(setup.bridge().start())
        await asyncio.wait_for(setup.phone_b.request("INVITE"), _TIMEOUT)
        start.cancel()
        with pytest.raises(asyncio.CancelledError):
            await start
        for phone in (setup.phone_a, setup.phone_b):
            await asyncio.wait_for(phone.request("CANCEL"), _TIMEOUT)
        assert _ports_are_free(
            setup.phone_a.offered_rtp_port, setup.phone_b.offered_rtp_port
        )

    _run(test)


def test_hang_up_while_ringing():
    """hang_up() during start() makes start() fail."""

    async def test(setup: _Setup):
        setup.phone_b.answer_on_invite = False
        bridge = setup.bridge()
        start = asyncio.create_task(bridge.start())
        await asyncio.wait_for(setup.phone_b.request("INVITE"), _TIMEOUT)
        bridge.hang_up()
        with pytest.raises(CallBridgeError, match="hung up"):
            await start
        await asyncio.wait_for(setup.phone_b.request("CANCEL"), _TIMEOUT)
        setup.on_ended.assert_not_called()

    _run(test)
