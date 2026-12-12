"""Test voip_utils VoIP functionality."""

import asyncio
import socket
import struct
from unittest.mock import ANY, AsyncMock, Mock, patch

import opuslib_next as opuslib
import pytest

from voip_utils.error import VoipError
from voip_utils.sip import CallInfo, SdpInfo, get_sip_endpoint
from voip_utils.voip import (
    _RTP_PORT_ATTEMPTS,
    RtpDatagramProtocol,
    VoipDatagramProtocol,
)


def _no_task(coro):
    """Stand in for asyncio.create_task, which needs a running event loop."""
    coro.close()
    return Mock()


class MockRtpDatagramProtocol(RtpDatagramProtocol):
    def __init__(self):
        super().__init__(opus_payload_type=123, create_task=_no_task)
        self.chunks = []

    def on_chunk(self, audio_bytes: bytes) -> None:
        self.chunks.append(audio_bytes)


class NullRtpDatagramProtocol(RtpDatagramProtocol):
    """RTP protocol that discards what it receives.

    Unlike MockRtpDatagramProtocol this one is driven by a real event loop, so
    it keeps the stock create_task.
    """

    def on_chunk(self, audio_bytes: bytes) -> None:
        pass


class MockVoipDatagramProtocol(VoipDatagramProtocol):
    def __init__(self):
        super().__init__(
            SdpInfo("username", 5, "session", "version"),
            lambda call_info, rtcp_state: NullRtpDatagramProtocol(
                rtcp_state=rtcp_state
            ),
        )


def _call_info(local_rtp_port=None):
    source = get_sip_endpoint("testsource")
    destination = get_sip_endpoint("destination")
    return CallInfo(
        caller_endpoint=destination,
        local_endpoint=source,
        caller_rtp_port=12345,
        # On the outgoing path this is the address from the remote SDP "c=" line
        server_ip="192.0.2.10",
        headers={
            "via": f"SIP/2.0/UDP {source.host}:{source.port}",
            "from": source.sip_header,
            "to": destination.sip_header,
            "contact": destination.sip_header,
            "call-id": "100",
            "cseq": "50 INVITE",
        },
        local_rtp_ip="127.0.0.1" if local_rtp_port else None,
        local_rtp_port=local_rtp_port,
    )


def _rtp_packet(payload_type: int, payload: bytes = b"\x00\x00\x00\x00") -> bytes:
    flags = 0b10000000  # version 2, no padding or extensions
    return struct.pack(">BBHLL", flags, payload_type, 1, 0, 0) + payload


def test_unknown_payload_type_does_not_end_the_call():
    """A payload type we don't handle is dropped, not treated as fatal.

    outgoing_call() offers telephone-event payload types in its SDP, so a phone
    is entitled to send DTMF mid-call. Tearing the call down in response would
    hang up on the user for pressing a key.
    """
    protocol = MockRtpDatagramProtocol()
    transport = Mock()
    transport.is_closing.return_value = False
    protocol.connection_made(transport)

    # 101 is the telephone-event payload type offered by outgoing_call().
    protocol.datagram_received(_rtp_packet(101), ("127.0.0.1", 5004))

    assert not protocol.chunks
    transport.close.assert_not_called()


def _free_port_pair() -> int:
    """Find a free port whose neighbour is free too, for RTP and RTCP."""
    while True:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind(("127.0.0.1", port + 1))
        except OSError:
            continue
        return port


def _rtp_address(call_info):
    """Start an RTP server for call_info and return the protocol's address."""

    async def run():
        protocol = MockVoipDatagramProtocol()
        rtp_protocol = (
            await protocol._create_rtp_server(  # pylint: disable=protected-access
                protocol.valid_protocol_factory,
                call_info,
                "127.0.0.1",
                _free_port_pair(),
            )
        )
        addr = rtp_protocol.addr
        rtp_protocol.disconnect()
        return addr

    return asyncio.run(run())


def _on_call(call_info):
    """Run on_call() with the RTP server stubbed out, return the answer mock."""

    async def run():
        # pylint: disable=protected-access
        protocol = MockVoipDatagramProtocol()
        protocol.connection_made(Mock())
        protocol.answer = Mock()
        protocol._create_rtp_server = AsyncMock()

        protocol.on_call(call_info)
        await asyncio.sleep(0)

        # The stub does not take over the allocated sockets
        for sock in protocol._create_rtp_server.call_args.args[4] or ():
            sock.close()

        return protocol.answer

    return asyncio.run(run())


def test_outgoing_call_rtp_address_comes_from_sdp():
    """An answered outgoing call knows where to send media straight away.

    Otherwise nothing is transmitted until the remote party sends to us first,
    which a listen-only callee never does.
    """
    assert _rtp_address(_call_info(local_rtp_port=23456)) == ("192.0.2.10", 12345)


def test_incoming_call_rtp_address_is_learned_from_traffic():
    """An incoming call still learns the address from the first packet.

    server_ip is our own address on that path, not the caller's.
    """
    assert _rtp_address(_call_info()) is None


def test_incoming_call_is_answered():
    """An incoming INVITE is answered with a 200 OK."""
    answer = _on_call(_call_info())

    answer.assert_called_once()


def test_outgoing_call_is_not_answered():
    """A call we placed ourselves must not be answered with a 200 OK.

    on_call() also runs when our own outgoing INVITE receives its 200 OK. The
    remote party has already answered at that point, so sending a 200 OK back
    makes it believe one of its own INVITEs was answered, and the two ends
    trade 200 OK and ACK messages indefinitely.
    """
    answer = _on_call(_call_info(local_rtp_port=23456))

    answer.assert_not_called()


class _NoFreePairSocket:
    """Socket whose RTCP port is always taken, so no consecutive pair is free."""

    binds = 0

    def __init__(self, *args, **kwargs):
        pass

    def setblocking(self, blocking):
        pass

    def bind(self, address):
        type(self).binds += 1
        if address[1] != 0:
            raise OSError("port in use")

    def getsockname(self):
        return ("0.0.0.0", 10000)

    def close(self):
        pass


def test_rtp_allocator_gives_up_instead_of_spinning():
    """Port exhaustion fails one call rather than stalling the event loop.

    The search runs on the loop, so looping until a pair frees up would block
    every other call for as long as the pressure lasts.
    """
    protocol = VoipDatagramProtocol(
        SdpInfo("username", 5, "session", "version"),
        valid_protocol_factory=lambda call_info, rtcp_state: Mock(),
    )
    protocol.connection_made(Mock())
    call_info = CallInfo(
        caller_endpoint=get_sip_endpoint("192.168.1.50"),
        local_endpoint=get_sip_endpoint("192.168.1.10"),
        caller_rtp_port=5004,
        server_ip="192.168.1.10",
        headers={"call-id": "100"},
    )

    _NoFreePairSocket.binds = 0
    with patch("voip_utils.voip.socket.socket", _NoFreePairSocket):
        with pytest.raises(VoipError):
            protocol.on_call(call_info)

    # Two binds per attempt: the RTP port, then the RTCP port above it.
    assert _NoFreePairSocket.binds == _RTP_PORT_ATTEMPTS * 2


def test_outgoing_call_rtp_address_must_be_an_ip_literal():
    """A c= line that is not an IPv4 literal is not used as an RTP destination.

    server_ip comes from the SDP of whoever answered, so it need not be an
    address at all. Handing a name to sendto() would resolve it on the event
    loop.
    """
    call_info = _call_info(local_rtp_port=23456)
    call_info.server_ip = "proxy.example.com"

    assert _rtp_address(call_info) is None


async def _sent_channels(sock: socket.socket) -> int:
    """Read one RTP packet from a socket, return its OPUS channel count."""
    loop = asyncio.get_running_loop()
    packet = await asyncio.wait_for(loop.sock_recv(sock, 4096), 5)
    return opuslib.api.decoder.packet_get_nb_channels(packet[12:])


def test_channels_are_set_per_call_on_a_reused_protocol():
    """Each call's first frame on the wire uses that call's channel count.

    Home Assistant hands the same protocol object to every call of a device.
    """

    async def run():
        # pylint: disable=protected-access
        rtp_protocol = NullRtpDatagramProtocol()
        voip_protocol = VoipDatagramProtocol(
            SdpInfo("username", 5, "session", "version"),
            lambda call_info, rtcp_state: rtp_protocol,
        )

        sent = []
        # None is a call we placed, which keeps the CallInfo default
        for channels in (1, 2, 1, None):
            call_info = _call_info()
            if channels is not None:
                call_info.opus_channels = channels

            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
                receiver.setblocking(False)
                receiver.bind(("127.0.0.1", 0))
                rtp_protocol.addr = receiver.getsockname()

                await voip_protocol._create_rtp_server(
                    voip_protocol.valid_protocol_factory,
                    call_info,
                    "127.0.0.1",
                    _free_port_pair(),
                )
                sent.append(await _sent_channels(receiver))
                voip_protocol.on_hangup(call_info)

        return sent

    assert asyncio.run(run()) == [1, 2, 1, 2]


def test_opus_payload_type():
    """The payload type applies to received and sent audio."""
    protocol = MockRtpDatagramProtocol()
    assert protocol.opus_payload_type == 123

    protocol.opus_payload_type = 96

    assert protocol.opus_payload_type == 96
    assert protocol.make_silence_frame()[1] == 96

    transport = Mock()
    transport.is_closing.return_value = False
    protocol.connection_made(transport)
    # A packet with the previous payload type is dropped
    protocol.datagram_received(_rtp_packet(123), ("127.0.0.1", 5004))
    assert not protocol.chunks


def _sent_frames(transport) -> list[bytes]:
    return [call.args[0] for call in transport.sendto.call_args_list]


def test_queue_audio():
    """Queued chunks shorter than a frame are sent without silence between."""
    silence = b"silence"
    # 10 ms of 16 kHz mono audio, half an RTP frame
    chunk = bytes(320)

    async def run():
        protocol = NullRtpDatagramProtocol()
        protocol.make_silence_frame = Mock(return_value=silence)
        transport = Mock()
        transport.is_closing.return_value = False
        protocol.connection_made(transport)
        protocol.addr = ("127.0.0.1", 5004)

        with pytest.raises(ValueError, match="whole PCM sample frames"):
            protocol.queue_audio(bytes(321), 16000, 2, 1)

        # The last 5 ms must be padded and sent before the wait returns.
        for _ in range(6):
            protocol.queue_audio(chunk, 16000, 2, 1)
        protocol.queue_audio(chunk[:160], 16000, 2, 1)
        await protocol.wait_for_queued_audio()

        frames = _sent_frames(transport)
        protocol.disconnect()
        return frames

    frames = asyncio.run(run())

    assert len(frames) >= 4
    assert silence not in frames[:4]
    assert all(frame == silence for frame in frames[4:])


def test_queue_audio_not_connected():
    """Audio is not queued without a call, and there is nothing to wait for."""

    async def run():
        protocol = NullRtpDatagramProtocol()
        protocol.queue_audio(bytes(640), 16000, 2, 1)
        assert protocol._output_audio_queue.empty()  # pylint: disable=protected-access

        transport = Mock()
        transport.is_closing.return_value = False
        protocol.connection_made(transport)
        protocol.queue_audio(bytes(640), 16000, 2, 1)
        protocol.disconnect()
        await asyncio.wait_for(protocol.wait_for_queued_audio(), 1)

    asyncio.run(run())


def _free_even_ports(count: int) -> int:
    """Find an even port where it and the count - 1 ports above it are free."""
    while True:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("", 0))
            first_port = sock.getsockname()[1]
        if first_port % 2 or first_port + count > 65536:
            continue
        try:
            for port in range(first_port, first_port + count):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.bind(("", port))
        except OSError:
            continue
        return first_port


def _ranged_protocol(rtp_port_range):
    protocol = VoipDatagramProtocol(
        SdpInfo("username", 5, "session", "version"),
        lambda call_info, rtcp_state: NullRtpDatagramProtocol(rtcp_state=rtcp_state),
        rtp_port_range=rtp_port_range,
    )
    protocol.connection_made(Mock())
    protocol.answer = Mock()
    return protocol


def test_rtp_port_range_is_held_until_hangup():
    """A call keeps its pair from the range, so a second call cannot get it.

    When the range is used up the call fails, and hanging up frees the pair.
    """
    port = _free_even_ports(2)

    async def run():
        # pylint: disable=protected-access
        protocol = _ranged_protocol((port, port + 1))

        protocol.on_call(_call_info())
        # The pair is taken before the RTP server task has run
        second_call = _call_info()
        second_call.headers["call-id"] = "101"
        with pytest.raises(VoipError):
            protocol.on_call(second_call)
        await asyncio.gather(*protocol._tasks)
        protocol.answer.assert_called_once_with(ANY, port)

        protocol.on_hangup(_call_info())
        await asyncio.sleep(0)
        protocol.on_call(_call_info())
        await asyncio.gather(*protocol._tasks)
        assert protocol.answer.call_count == 2
        protocol.on_hangup(_call_info())
        await asyncio.sleep(0)

    asyncio.run(run())


def test_rtp_port_range_skips_a_taken_pair():
    """A pair with a port in use is skipped, and RTP ports stay even."""
    port = _free_even_ports(4)

    async def run():
        # pylint: disable=protected-access
        protocol = _ranged_protocol((port - 1, port + 3))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("", port + 1))
            protocol.on_call(_call_info())
        await asyncio.gather(*protocol._tasks)
        protocol.answer.assert_called_once_with(ANY, port + 2)
        protocol.on_hangup(_call_info())
        await asyncio.sleep(0)

    asyncio.run(run())


def test_rtp_disconnect_releases_only_its_dialog_ports():
    port = _free_even_ports(4)

    async def run():
        # pylint: disable=protected-access
        media = []

        def factory(call_info, rtcp_state):
            protocol = NullRtpDatagramProtocol(rtcp_state=rtcp_state)
            media.append(protocol)
            return protocol

        protocol = _ranged_protocol((port, port + 3))
        protocol.valid_protocol_factory = factory
        first = _call_info()
        second = _call_info()
        second.headers["call-id"] = "101"
        protocol.on_call(first)
        protocol.on_call(second)
        await asyncio.gather(*protocol._tasks)
        media[0].disconnect()
        await asyncio.sleep(0)
        protocol.on_hangup(first)
        assert media[1].transport is not None
        protocol.on_call(first)
        await asyncio.gather(*protocol._tasks)
        assert protocol.answer.call_args.args[1] == port
        protocol.on_hangup(first)
        protocol.on_hangup(second)

    asyncio.run(run())


def test_rtp_sockets_are_closed_when_the_rtp_server_fails():
    """Ports allocated for a call are released if its RTP server cannot start."""
    port = _free_even_ports(2)

    def failing_factory(call_info, rtcp_state):
        raise RuntimeError("no protocol")

    async def run():
        # pylint: disable=protected-access
        protocol = _ranged_protocol((port, port + 1))
        sockets = protocol._allocate_rtp_sockets()
        with pytest.raises(RuntimeError):
            await protocol._create_rtp_server(
                failing_factory, _call_info(), "", port, sockets
            )
        assert sockets[0].fileno() == -1
        await asyncio.sleep(0)
        # Both ports can be bound again
        rtp_sock, rtcp_sock = protocol._allocate_rtp_sockets()
        assert rtp_sock.getsockname()[1] == port
        rtp_sock.close()
        rtcp_sock.close()

    asyncio.run(run())


@pytest.mark.parametrize(
    "rtp_port_range", [(0, 10), (10001, 10000), (10001, 10001), (65535, 65536)]
)
def test_invalid_rtp_port_range(rtp_port_range):
    with pytest.raises(ValueError):
        _ranged_protocol(rtp_port_range)
