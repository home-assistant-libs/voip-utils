"""Voice over IP (VoIP) implementation."""

import asyncio
import logging
import socket
import struct
import threading
from abc import ABC, abstractmethod
from collections.abc import Coroutine
from dataclasses import dataclass
from typing import Any, Callable, Optional, Set, cast

from .const import OPUS_PAYLOAD_TYPE
from .error import RtpError, VoipError
from .rtp_audio import RtpOpusInput, RtpOpusOutput
from .sip import CallInfo, SdpInfo, SipDatagramProtocol
from .util import is_ipv4_address

_LOGGER = logging.getLogger(__name__)
_RTCP_BYE = 203

# Consecutive RTP/RTCP port pairs to try before giving up on a call.
_RTP_PORT_ATTEMPTS = 100


@dataclass
class RtcpState:
    """State of a call according to RTCP packets received."""

    bye_callback: Optional[Callable[[], None]] = None


CallProtocolFactory = Callable[[CallInfo, RtcpState], asyncio.Protocol]


@dataclass
class AudioOutputChunk:
    data: bytes
    rate: int
    width: int
    channels: int
    is_end: bool = False
    finished: threading.Event | None = None


@dataclass
class RtpFrame:
    data: bytes
    finished: threading.Event | None = None


class VoipDatagramProtocol(SipDatagramProtocol):
    """UDP server for Voice over IP (VoIP)."""

    def __init__(
        self,
        sdp_info: SdpInfo,
        valid_protocol_factory: CallProtocolFactory,
        invalid_protocol_factory: Optional[CallProtocolFactory] = None,
        *,
        advertised_ip: Optional[str] = None,
        rtp_port_range: Optional[tuple[int, int]] = None,
    ) -> None:
        """Set up VoIP call handler.

        rtp_port_range is the inclusive (first, last) range of UDP ports for the
        media of incoming calls, such as the ports a container publishes. Each
        call takes an even RTP port and the RTCP port above it. Without it, the
        operating system picks the ports.
        """
        super().__init__(sdp_info, advertised_ip=advertised_ip)
        self._rtp_ports: Optional[range] = None
        if rtp_port_range is not None:
            first_port, last_port = rtp_port_range
            if not 1 <= first_port <= last_port <= 65535:
                raise ValueError(f"Invalid RTP port range: {rtp_port_range}")
            # RTP ports are even, with RTCP on the odd port above (RFC 3550)
            self._rtp_ports = range(first_port + first_port % 2, last_port, 2)
            if not self._rtp_ports:
                raise ValueError(
                    f"RTP port range has no RTP/RTCP port pair: {rtp_port_range}"
                )
        self.valid_protocol_factory = valid_protocol_factory
        self.invalid_protocol_factory = invalid_protocol_factory
        self._tasks: Set[asyncio.Future[Any]] = set()
        self._media_calls: dict[str, tuple[int, Callable[[], object]]] = {}

    def is_valid_call(self, call_info: CallInfo) -> bool:
        """Filter calls."""
        return True

    def on_call(self, call_info: CallInfo):
        """Answer incoming calls and start RTP server on a random port."""
        call_id = call_info.call_id
        if call_id in self._media_calls:
            if call_info.local_rtp_port is None:
                self.answer(call_info, self._media_calls[call_id][0])
            return
        protocol_factory = (
            self.valid_protocol_factory
            if self.is_valid_call(call_info)
            else self.invalid_protocol_factory
        )
        if protocol_factory is None:
            _LOGGER.debug("Call rejected: %s", call_info)
            return

        # An outgoing call we placed already carries the RTP port we advertised
        # in our INVITE, and the remote party is the one that answered it.
        is_outgoing_call = call_info.local_rtp_port is not None

        rtp_ip = ""
        sockets: Optional[tuple[socket.socket, socket.socket]] = None
        if call_info.local_rtp_port is None:
            # The sockets stay bound until the RTP server takes them over, so
            # concurrent calls cannot be given the same ports.
            sockets = self._allocate_rtp_sockets()
            rtp_ip, rtp_port = sockets[0].getsockname()[:2]
        else:
            rtp_ip = call_info.local_rtp_ip if call_info.local_rtp_ip else ""
            rtp_port = call_info.local_rtp_port

        _LOGGER.debug(
            "Starting RTP server on ip=%s, rtp_port=%s, rtcp_port=%s",
            rtp_ip,
            rtp_port,
            rtp_port + 1,
        )

        # Handle RTP packets in RTP server
        rtp_task = asyncio.create_task(
            self._create_rtp_server(
                protocol_factory, call_info, rtp_ip, rtp_port, sockets
            )
        )
        self._tasks.add(rtp_task)

        cancel_setup = rtp_task.cancel

        def setup_finished(task):
            self._tasks.discard(task)
            if task.cancelled() or task.exception() is not None:
                if self._media_calls.get(call_id) == (rtp_port, cancel_setup):
                    self._media_calls.pop(call_id)
                for sock in sockets or ():
                    sock.close()
                if not task.cancelled():
                    _LOGGER.error("RTP setup failed: %s", task.exception())

        self._media_calls[call_id] = (rtp_port, cancel_setup)
        rtp_task.add_done_callback(setup_finished)

        if not is_outgoing_call:
            # Tell caller to start sending/receiving RTP audio.
            # Only incoming calls are answered here: replying to our own
            # outgoing call with a 200 OK would restart the INVITE exchange at
            # the remote end.
            self.answer(call_info, rtp_port)

    def _allocate_rtp_sockets(self) -> tuple[socket.socket, socket.socket]:
        """Bind sockets to a free RTP port and the RTCP port above it."""
        if self._rtp_ports is None:
            # Bounded: this runs on the event loop, so an unbounded search
            # under port pressure would stall every other call rather than
            # failing just this one.
            for _ in range(_RTP_PORT_ATTEMPTS):
                rtp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                # Bind to a random UDP port
                rtp_sock.bind(("", 0))
                if sockets := self._bind_rtcp_socket(rtp_sock):
                    return sockets
            raise VoipError(
                "No free RTP/RTCP port pair found after "
                f"{_RTP_PORT_ATTEMPTS} attempts"
            )

        for rtp_port in self._rtp_ports:
            rtp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                rtp_sock.bind(("", rtp_port))
            except OSError:
                rtp_sock.close()
                continue
            if sockets := self._bind_rtcp_socket(rtp_sock):
                return sockets
        raise VoipError(
            "No free RTP/RTCP port pair in range "
            f"{self._rtp_ports.start}-{self._rtp_ports.stop}"
        )

    @staticmethod
    def _bind_rtcp_socket(
        rtp_sock: socket.socket,
    ) -> Optional[tuple[socket.socket, socket.socket]]:
        """Bind the port above rtp_sock for RTCP, or close rtp_sock."""
        rtcp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            rtcp_sock.bind(("", rtp_sock.getsockname()[1] + 1))
        except OSError:
            rtcp_sock.close()
            rtp_sock.close()
            return None
        return rtp_sock, rtcp_sock

    def on_hangup(self, call_info: CallInfo):
        """Handle the end of a call."""
        call_id = call_info.call_id
        if media := self._media_calls.pop(call_id, None):
            media[1]()

    async def _create_rtp_server(
        self,
        protocol_factory: CallProtocolFactory,
        call_info: CallInfo,
        rtp_ip: str,
        rtp_port: int,
        sockets: Optional[tuple[socket.socket, socket.socket]] = None,
    ):
        # Shared state between RTP/RTCP servers
        rtcp_state = RtcpState()

        loop = asyncio.get_running_loop()

        def create_rtp_protocol() -> asyncio.Protocol:
            # A protocol may be reused across calls, and each caller has its own
            # requirements. Done here so that even the first frame respects them.
            protocol = protocol_factory(call_info, rtcp_state)
            if isinstance(protocol, RtpDatagramProtocol):
                if protocol.on_disconnect is not None:
                    raise VoipError("RTP protocol already belongs to a call")
                protocol.set_output_channels(call_info.opus_channels)
            return protocol

        rtp_sock, rtcp_sock = sockets if sockets is not None else (None, None)
        rtcp_transport = None
        try:
            # RTCP server
            rtcp_transport, rtcp_protocol = await loop.create_datagram_endpoint(
                lambda: RtcpDatagramProtocol(rtcp_state),
                **_endpoint_address(rtcp_sock, (rtp_ip, rtp_port + 1)),
            )
            # The transport owns the socket now
            rtcp_sock = None

            # RTP server
            _, rtp_protocol = await loop.create_datagram_endpoint(
                create_rtp_protocol,
                **_endpoint_address(rtp_sock, (rtp_ip, rtp_port)),
            )
            rtp_sock = None
            rtp = cast(RtpDatagramProtocol, rtp_protocol)
            rtcp = cast(RtcpDatagramProtocol, rtcp_protocol)
            call_id = call_info.call_id

            def release_ports():
                rtcp.disconnect()
                self._media_calls.pop(call_id, None)

            rtp.on_disconnect = release_ports
            self._media_calls[call_id] = (rtp_port, rtp.disconnect)
            rtcp_transport = None
        finally:
            if rtcp_transport is not None:
                rtcp_transport.close()
            # Release the ports of a call whose RTP server did not start
            for sock in (rtp_sock, rtcp_sock):
                if sock is not None:
                    sock.close()

        if (
            call_info.local_rtp_port is not None
            and call_info.server_ip
            and is_ipv4_address(call_info.server_ip)
            and call_info.caller_rtp_port
        ):
            # For an outgoing call the remote SDP already told us where to send
            # media, so take the address from there. Otherwise datagram_received()
            # is the only thing that ever sets it, and we cannot transmit -- not
            # even the silence frames that keep the RTP stream alive -- until the
            # remote party sends to us first. A callee that only listens, such as
            # a PSTN gateway playing a one-way announcement, never does.
            rtp.addr = (call_info.server_ip, call_info.caller_rtp_port)
            _LOGGER.debug("Sending RTP to %s", rtp.addr)
        return rtp


def _endpoint_address(
    sock: Optional[socket.socket], local_addr: tuple[str, int]
) -> dict[str, Any]:
    """Get create_datagram_endpoint() arguments for a bound socket or address."""
    return {"sock": sock} if sock is not None else {"local_addr": local_addr}


class RtpDatagramProtocol(asyncio.DatagramProtocol, ABC):
    """Handle RTP audio input/output for a VoIP call."""

    def __init__(
        self,
        rate: int = 16000,
        width: int = 2,
        channels: int = 1,
        opus_payload_type: int = OPUS_PAYLOAD_TYPE,
        rtcp_state: Optional[RtcpState] = None,
        create_task: Callable[[Coroutine], asyncio.Task] | None = None,
    ) -> None:
        """Set up RTP server."""
        self.rtcp_state = rtcp_state
        self.on_disconnect: Callable[[], None] | None = None

        if self.rtcp_state is not None:
            # Automatically disconnect when BYE is received over RTCP
            self.rtcp_state.bye_callback = self.disconnect

        # Desired format for input audio
        self.rate = rate
        self.width = width
        self.channels = channels

        self.transport = None
        # Destination for outgoing RTP. Matches the "addr" argument of
        # send_audio(), so it is kept loosely typed.
        self.addr: Any = None

        self._audio_queue: "asyncio.Queue[bytes]" = asyncio.Queue()
        self._rtp_input = RtpOpusInput(opus_payload_type=opus_payload_type)
        self._rtp_output = RtpOpusOutput(opus_payload_type=opus_payload_type)
        self._create_task = create_task or asyncio.create_task
        self._sender_task = None
        self._output_audio_queue: asyncio.Queue = asyncio.Queue()
        self._rtp_queue: asyncio.Queue = asyncio.Queue()
        self._pending_audio_events: set[threading.Event] = set()
        self._is_connected: bool = False

    @property
    def opus_payload_type(self) -> int:
        """RTP payload type of the Opus audio."""
        return self._rtp_output.opus_payload_type

    @opus_payload_type.setter
    def opus_payload_type(self, opus_payload_type: int) -> None:
        self._rtp_input.opus_payload_type = opus_payload_type
        self._rtp_output.opus_payload_type = opus_payload_type

    def disconnect(self):
        self._is_connected = False
        release_ports = self.on_disconnect
        if release_ports is not None:
            self.on_disconnect = None
            release_ports()  # pylint: disable=not-callable
        if self.transport is not None:
            _LOGGER.debug("Closing RTP transport")
            self.transport.close()
            self.transport = None

        # Fix for https://github.com/home-assistant/core/issues/175718:
        # cancel a still-running sender task synchronously instead of
        # relying on it to notice self._is_connected went False on its own
        # ~20ms loop tick and clear itself via the done-callback later. If a
        # protocol object is reused across calls (as the VoIP assist
        # satellite does) and a new call's connection_made() runs before
        # that done-callback fires, connection_made() sees a stale,
        # not-yet-None _sender_task and never starts a fresh output loop -
        # so queued audio is queued forever and every send_audio() call
        # times out, even though inbound audio keeps working fine.
        if self._sender_task is not None and not self._sender_task.done():
            _LOGGER.debug("Cancelling still-running sender task on disconnect")
            self._sender_task.cancel()
        self._sender_task = None

        for event in self._pending_audio_events:
            event.set()

        self._clear_queue(self._audio_queue)
        self._clear_queue(self._output_audio_queue)
        self._clear_queue(self._rtp_queue)
        self._rtp_output.reset()

        self._pending_audio_events.clear()

    def connection_made(self, transport):
        """Server is ready."""
        self.transport = transport
        self._is_connected = True
        # See the fix note in disconnect() above: also treat an already-
        # finished (but not yet None) sender task as needing a fresh output
        # loop, in case disconnect()'s cancellation above raced with this
        # connection_made() call for a newly reused protocol object.
        if self._sender_task is None or self._sender_task.done():
            _LOGGER.debug("Starting output loop")
            self._sender_task = self._create_task(self._output_loop())
            self._sender_task.add_done_callback(self._output_finished)

    def datagram_received(self, data, addr):
        """Decode RTP + OPUS into raw audio."""
        if not self._is_connected:
            return

        self.addr = addr

        try:
            # STT expects 16Khz mono with 16-bit samples
            audio_bytes = self._rtp_input.process_packet(
                data,
                self.rate,
                self.width,
                self.channels,
            )

            self.on_chunk(audio_bytes)
        except RtpError:
            # Drop packets we can't decode instead of ending the call. Our own
            # SDP offers telephone-event payload types alongside OPUS, so a
            # phone sending DTMF is expected rather than exceptional.
            _LOGGER.debug("Ignoring RTP packet from %s", addr, exc_info=True)
        except Exception as err:
            self.disconnect()
            raise err

    @abstractmethod
    def on_chunk(self, audio_bytes: bytes) -> None:
        """Handle raw audio chunk."""

    def send_audio(
        self,
        audio_bytes: bytes,
        rate: int,
        width: int,
        channels: int,
        addr: Any = None,
        sleep_ratio: float = 1.0,
        silence_before: float = 0.0,
    ) -> None:
        """Send audio from WAV file in chunks over RTP."""
        if not self._is_connected:
            _LOGGER.debug("Not connected, can't send audio")
            return

        addr = addr or self.addr
        if addr is None:
            _LOGGER.debug("No destination address, can't send audio")
            raise ValueError("Destination address not set")

        # Add silence before actual audio to allow time for the user to pick up the phone.
        silence_bytes = bytes(int(rate * silence_before) * width * channels)
        audio_bytes = silence_bytes + audio_bytes
        _LOGGER.debug("Adding %s bytes of audio to output queue", len(audio_bytes))

        finished = threading.Event()
        self._pending_audio_events.add(finished)
        self._output_audio_queue.put_nowait(
            AudioOutputChunk(audio_bytes, rate, width, channels, False, finished)
        )
        _LOGGER.debug("Audio put_nowait completed")
        # Set timeout to expected audio time plus a 25% margin
        _LOGGER.debug("Rate %s, width %s, channels %s", rate, width, channels)
        timeout = (len(audio_bytes) / (rate * width * channels) + 1) * 1.25
        _LOGGER.debug("Waiting for audio to play with %s second timeout", timeout)
        if not finished.wait(timeout):
            _LOGGER.debug("Voip send audio timed out waiting for audio to play")
        else:
            _LOGGER.debug("Voip send audio finished sending")

    def set_output_channels(self, channels: int) -> None:
        """Set the number of OPUS channels sent to the other party."""
        self._rtp_output.set_channels(channels)

    def queue_audio(
        self, audio_bytes: bytes, rate: int, width: int, channels: int
    ) -> None:
        """Queue raw audio to send over RTP, without waiting for it to play.

        Call this from the event loop with whole PCM sample frames.
        """
        if not self._is_connected:
            _LOGGER.debug("Not connected, can't queue audio")
            return

        if rate <= 0 or width not in (1, 2, 3, 4) or channels not in (1, 2):
            raise ValueError("Invalid PCM format")
        if len(audio_bytes) % (width * channels):
            raise ValueError("Expected whole PCM sample frames")

        self._output_audio_queue.put_nowait(
            AudioOutputChunk(audio_bytes, rate, width, channels)
        )

    async def wait_for_queued_audio(self) -> None:
        """Pad the last partial frame and wait for playback or the end of the call."""
        if not self._is_connected:
            return

        output = self._rtp_output
        self._output_audio_queue.put_nowait(
            AudioOutputChunk(
                b"", output.opus_rate, output.opus_width, output.opus_channels, True
            )
        )
        while self._is_connected and not (
            self._output_audio_queue.empty() and self._rtp_queue.empty()
        ):
            await asyncio.sleep(0.020)

    def make_silence_frame(self):
        """Make a frame of silence to keep RTP alive."""
        return self._rtp_output.silence_frame()

    async def _output_loop(self) -> None:
        """Handles scheduling audio output."""
        loop = asyncio.get_running_loop()
        next_send = loop.time()
        while self._is_connected:
            # A chunk shorter than a frame gives no RTP frame, so take chunks
            # until there is a frame to send.
            while self._rtp_queue.empty():
                try:
                    audio = self._output_audio_queue.get_nowait()
                except asyncio.QueueEmpty:
                    break

                _LOGGER.debug("Got audio from output queue")
                rtp = list(
                    self._rtp_output.process_audio(
                        audio.data,
                        audio.rate,
                        audio.width,
                        audio.channels,
                        audio.is_end,
                    )
                )
                for index, rtp_bytes in enumerate(rtp):
                    is_last = index == len(rtp) - 1
                    if is_last:
                        self._rtp_queue.put_nowait(RtpFrame(rtp_bytes, audio.finished))
                    else:
                        self._rtp_queue.put_nowait(RtpFrame(rtp_bytes))

            try:
                frame = self._rtp_queue.get_nowait()
            except asyncio.QueueEmpty:
                frame = RtpFrame(self.make_silence_frame())

            if (
                self._is_connected
                and self.addr is not None
                and self.transport is not None
                and not self.transport.is_closing()
            ):
                self.transport.sendto(frame.data, self.addr)
                if frame.finished is not None:
                    _LOGGER.debug("Finished sending audio")
                    frame.finished.set()
                    self._pending_audio_events.discard(frame.finished)

            # Maintain a fixed 20 ms RTP clock.
            next_send += 0.020
            await asyncio.sleep(max(0, next_send - loop.time()))

    def _output_finished(self, task: asyncio.Task) -> None:
        """Cleanup after output loop completes."""
        _LOGGER.debug("Clearing sender task")
        if self._sender_task is task:
            self._sender_task = None

    @staticmethod
    def _clear_queue(queue: asyncio.Queue) -> None:
        """Clear a queue."""
        while not queue.empty():
            queue.get_nowait()


class RtcpDatagramProtocol(asyncio.DatagramProtocol, ABC):
    """UDP server for the Real-time Transport Control Protocol (RTCP)."""

    def __init__(self, state: RtcpState) -> None:
        """Set up RTCP server."""
        self.transport = None
        self.state = state
        self._is_connected = False

    def connection_made(self, transport):
        """Server ready."""
        self.transport = transport
        self._is_connected = True

    def disconnect(self):
        self._is_connected = False
        if self.transport is not None:
            self.transport.close()
            self.transport = None

    def datagram_received(self, data: bytes, addr):
        """Handle INVITE SIP messages."""
        if not self._is_connected:
            return

        try:
            if len(data) < 8:
                raise ValueError("RTCP packet is too small")

            # See: https://en.wikipedia.org/wiki/RTP_Control_Protocol#Packet_header
            _flags, packet_type, _packet_length, _ssrc = struct.unpack(
                ">BBHL", data[:8]
            )

            if packet_type == _RTCP_BYE:
                _LOGGER.debug("Received BYE message via RTCP from %s", addr)
                self.disconnect()

                if self.state.bye_callback is not None:
                    self.state.bye_callback()

        except Exception:
            _LOGGER.exception("Unexpected error handling RTCP packet")
