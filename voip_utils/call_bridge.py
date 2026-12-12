"""Bridge the audio of two outgoing calls, such as for an intercom."""

from __future__ import annotations

import asyncio
import logging
import socket
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from typing import Optional

from .error import VoipError
from .sip import CallInfo, SipEndpoint
from .util import is_ipv4_address
from .voip import VoipDatagramProtocol

_LOGGER = logging.getLogger(__name__)

_RTP_HEADER_SIZE = 12


class CallBridgeError(VoipError):
    """The bridge could not connect both calls."""


class _MediaProtocol(asyncio.DatagramProtocol):
    def __init__(self, on_datagram: Callable[[bytes, tuple[str, int]], None]):
        self._on_datagram = on_datagram

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self._on_datagram(data, addr)


@dataclass
class _Leg:
    destination: SipEndpoint
    rtp: Optional[asyncio.DatagramTransport] = None
    rtcp: Optional[asyncio.DatagramTransport] = None
    call: Optional[CallInfo] = None
    answered: bool = False
    ended: bool = False

    @property
    def media_address(self) -> tuple[str, int]:
        assert self.call is not None
        return self.call.server_ip, self.call.caller_rtp_port


class CallBridge:
    """Call two SIP endpoints and relay the OPUS audio between them.

    Each call has its own RTP and RTCP ports, and the bridge owns both calls:
    the ordinary call handling of the protocol never sees them. Audio is only
    relayed when both calls are answered, and only from the address each
    answer gave.
    """

    def __init__(
        self,
        protocol: VoipDatagramProtocol,
        source: SipEndpoint,
        destination_a: SipEndpoint,
        destination_b: SipEndpoint,
        *,
        answer_timeout: Optional[float] = 30.0,
        on_ended: Optional[Callable[[], None]] = None,
    ) -> None:
        """Set up a bridge. on_ended is called once when a connected bridge ends."""
        self._protocol = protocol
        self._source = source
        self._destinations = (destination_a, destination_b)
        self._answer_timeout = answer_timeout
        self._on_ended = on_ended
        self._legs: list[_Leg] = []
        self._connected: Optional[asyncio.Future[None]] = None
        self._is_up = False
        self._closed = False

    @property
    def is_connected(self) -> bool:
        """Return True while both calls are answered and audio is relayed."""
        return self._is_up and not self._closed

    async def start(self) -> None:
        """Call both endpoints and wait until both answer.

        Raises CallBridgeError when a call is rejected, ends or is not answered
        in time. Both calls are then ended and their ports released.
        """
        if self._connected is not None or self._closed:
            raise RuntimeError("Call bridge already started")
        self._connected = asyncio.get_running_loop().create_future()
        try:
            for destination in self._destinations:
                leg = _Leg(destination)
                self._legs.append(leg)
                await self._open_media(leg)
                if self._closed:
                    break
            if not self._closed:
                for leg in self._legs:
                    assert leg.rtp is not None
                    leg.call = self._protocol.outgoing_call(
                        self._source,
                        leg.destination,
                        leg.rtp.get_extra_info("sockname")[1],
                        on_answer=partial(self._on_answer, leg),
                        on_end=partial(self._on_end, leg),
                    )
            await asyncio.wait_for(self._connected, self._answer_timeout)
        except asyncio.TimeoutError:
            self._close()
            raise CallBridgeError("Calls were not answered in time") from None
        except BaseException:
            self._close()
            # hang_up() can run while an endpoint is still being opened.
            self._release_media()
            self._connected.cancel()
            raise

    def hang_up(self) -> None:
        """End both calls and release their ports."""
        self._close("Call bridge was hung up")

    async def _open_media(self, leg: _Leg) -> None:
        loop = asyncio.get_running_loop()
        # pylint: disable-next=protected-access
        sockets = self._protocol._allocate_rtp_sockets()
        rtp_sock: Optional[socket.socket] = sockets[0]
        rtcp_sock: Optional[socket.socket] = sockets[1]
        try:
            leg.rtp, _ = await loop.create_datagram_endpoint(
                lambda: _MediaProtocol(partial(self._on_rtp, leg)), sock=rtp_sock
            )
            rtp_sock = None
            leg.rtcp, _ = await loop.create_datagram_endpoint(
                lambda: _MediaProtocol(partial(self._on_rtcp, leg)), sock=rtcp_sock
            )
            rtcp_sock = None
        finally:
            for sock in (rtp_sock, rtcp_sock):
                if sock is not None:
                    sock.close()

    def _on_answer(self, leg: _Leg, call: CallInfo) -> None:
        leg.answered = True
        if not is_ipv4_address(call.server_ip):
            self._close(f"{leg.destination.uri} answered without an IPv4 address")
            return
        assert self._connected is not None
        if not self._connected.done() and all(other.answered for other in self._legs):
            self._is_up = True
            self._connected.set_result(None)

    def _on_end(self, leg: _Leg, status: Optional[int]) -> None:
        leg.ended = True
        if status is None:
            self._close(f"{leg.destination.uri} ended the call")
        else:
            self._close(f"{leg.destination.uri} rejected the call: {status}")

    def _on_rtp(self, leg: _Leg, data: bytes, addr: tuple[str, int]) -> None:
        if not self.is_connected:
            return
        if tuple(addr[:2]) != leg.media_address:
            _LOGGER.debug("Dropping RTP from unexpected source %s", addr)
            return
        call = leg.call
        other = self._legs[1] if leg is self._legs[0] else self._legs[0]
        assert call is not None and other.call is not None and other.rtp is not None
        # Only the negotiated OPUS stream is relayed, so DTMF events and other
        # codecs never reach the other phone.
        if (
            len(data) < _RTP_HEADER_SIZE
            or data[0] >> 6 != 2
            or data[1] & 0x7F != call.opus_payload_type
        ):
            return
        # Each phone may have picked another dynamic payload type for OPUS
        packet = bytearray(data)
        packet[1] = (data[1] & 0x80) | other.call.opus_payload_type
        other.rtp.sendto(bytes(packet), other.media_address)

    def _on_rtcp(self, leg: _Leg, data: bytes, addr: tuple[str, int]) -> None:
        if not self.is_connected:
            return
        host, port = leg.media_address
        if addr != (host, port + 1):
            return
        other = self._legs[1] if leg is self._legs[0] else self._legs[0]
        host, port = other.media_address
        if port < 65535:
            assert other.rtcp is not None
            other.rtcp.sendto(data, (host, port + 1))

    def _close(self, reason: Optional[str] = None) -> None:
        if self._closed:
            return
        self._closed = True
        for leg in self._legs:
            if leg.call is not None and not leg.ended:
                leg.ended = True
                try:
                    # Sends CANCEL while ringing and BYE once answered
                    self._protocol.cancel_call(leg.call)
                except Exception:  # pylint: disable=broad-exception-caught
                    _LOGGER.exception("Error ending call to %s", leg.destination.uri)
        self._release_media()

        if self._is_up:
            if self._on_ended is not None:
                self._on_ended()
        elif reason is not None and self._connected is not None:
            if not self._connected.done():
                self._connected.set_exception(CallBridgeError(reason))

    def _release_media(self) -> None:
        for leg in self._legs:
            for transport in (leg.rtp, leg.rtcp):
                if transport is not None:
                    transport.close()
