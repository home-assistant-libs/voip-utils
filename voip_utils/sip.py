"""Implementation of SIP (Session Initiation Protocol)."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
import secrets
import socket
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Optional, Tuple

from .const import OPUS_PAYLOAD_TYPE
from .error import VoipError
from .util import is_ipv4_address

SIP_PORT = 5060

_LOGGER = logging.getLogger(__name__)
_CRLF = "\r\n"

VOIP_UTILS_AGENT = "voip-utils"


@dataclass
class SdpInfo:
    """Information for Session Description Protocol (SDP)."""

    username: str
    id: int
    session_name: str
    version: str


@dataclass
class SipEndpoint:
    """Information about a SIP endpoint."""

    sip_header: str
    uri: str = field(init=False)
    scheme: str = field(init=False)
    host: str = field(init=False)
    port: int = field(init=False)
    username: str | None = field(init=False)
    description: str | None = field(init=False)
    uri_parameters: dict[str, str] | None = field(init=False)
    uri_headers: dict[str, str] | None = field(init=False)
    header_parameters: dict[str, str] | None = field(init=False)

    def __post_init__(self) -> None:
        header_pattern = re.compile(
            r"""
           ^\s*
           (?:(?P<description>\b[^<\s"]+\b|"[^"]+")\s*)?
           (?:
            <(?P<uri_bracketed>sips?:[^>]+)>
            |
            (?P<uri_unbracketed>sips?:[^\s;]+)
           )
           \s*
           (?P<header_params>(?:;\s*[^=;]+(?:=[^;]*)?)*)
           .*$
        """,
            re.VERBOSE | re.IGNORECASE,
        )
        header_match = header_pattern.match(self.sip_header)
        if header_match is not None:
            description_token = header_match.group("description")
            if description_token is not None:
                self.description = description_token.strip('"')
            else:
                self.description = None
            self.uri = (
                header_match.group("uri_bracketed")
                if header_match.group("uri_bracketed")
                else header_match.group("uri_unbracketed")
            )
            uri_pattern = re.compile(
                r"(?P<scheme>sips?):(?:(?P<user>[^@]+)@)?(?P<host>[^:;?]+)(?::(?P<port>\d+))?(?P<params>(?:;[^;=?]+(?:=[^;?]*)?)*)?(?:\?(?P<headers>[^#]*))?"
            )
            uri_match = uri_pattern.match(self.uri)
            if uri_match is None:
                raise ValueError("Invalid SIP uri")
            self.scheme = uri_match.group("scheme")
            self.username = uri_match.group("user")
            self.host = uri_match.group("host")
            self.port = (
                int(uri_match.group("port")) if uri_match.group("port") else SIP_PORT
            )
            self.uri_parameters: dict[str, str] = {}
            if uri_match.group("params"):
                for param in uri_match.group("params").lstrip(";").split(";"):
                    if "=" in param:
                        key, value = param.split("=", 1)
                        self.uri_parameters[key.strip()] = value.strip()
                    elif param.strip():
                        self.uri_parameters[param.strip()] = ""
            self.uri_headers: dict[str, str] = {}
            if uri_match.group("headers"):
                for pair in uri_match.group("headers").split("&"):
                    if "=" in pair:
                        key, value = pair.split("=", 1)
                        self.uri_headers[key.strip()] = value.strip()
            self.header_parameters: dict[str, str] = {}
            if header_match.group("header_params"):
                for param in header_match.group("header_params").lstrip(";").split(";"):
                    if "=" in param:
                        key, value = param.split("=", 1)
                        self.header_parameters[key.strip()] = value.strip()
                    elif param.strip():
                        self.header_parameters[param.strip()] = ""

        else:
            raise ValueError("Invalid SIP header")

    @property
    def base_uri(self) -> str:
        user_part = f"{self.username}@" if self.username else ""
        port_part = f":{self.port}" if self.port != SIP_PORT else ""
        return f"{self.scheme}:{user_part}{self.host}{port_part}"

    @property
    def name_addr(self) -> str:
        """Return the name and URI without dialog parameters."""
        return (
            self.sip_header.split(">", 1)[0] + ">"
            if "<" in self.sip_header
            else f"<{self.uri}>"
        )


@dataclass
class SipMessage:
    """Data parsed from a SIP message."""

    protocol: str
    method: Optional[str]
    request_uri: Optional[str]
    code: Optional[str]
    reason: Optional[str]
    headers: dict[str, str]
    body: str

    @staticmethod
    def parse_sip(message: str, header_lowercase: bool = True) -> SipMessage:
        """Parse a SIP message into a SipMessage object."""
        lines = message.splitlines()

        method: Optional[str] = None
        request_uri: Optional[str] = None
        code: Optional[str] = None
        reason: Optional[str] = None
        headers: dict[str, str] = {}
        offset: int = 0

        first_line = True

        # See: https://datatracker.ietf.org/doc/html/rfc3261
        for line in lines:
            if first_line:
                if line:
                    offset += len(line) + len(_CRLF)
                    line_parts = line.split()
                    if line_parts[0].startswith("SIP"):
                        protocol = line_parts[0]
                        code = line_parts[1]
                        reason = line_parts[2]
                    else:
                        method = line_parts[0]
                        request_uri = line_parts[1]
                        protocol = line_parts[2]
                    first_line = False
                else:
                    offset += len(_CRLF)
            elif not line:
                offset += len(_CRLF)
                break
            else:
                offset += len(line) + len(_CRLF)
                key, value = line.split(":", maxsplit=1)
                headers[key.lower() if header_lowercase else key] = value.strip()

        body = message[offset:]
        return SipMessage(protocol, method, request_uri, code, reason, headers, body)


@dataclass
class CallInfo:
    """Information gathered from an INVITE message."""

    caller_endpoint: SipEndpoint
    local_endpoint: SipEndpoint
    caller_rtp_port: int
    server_ip: str
    headers: dict[str, str]
    opus_payload_type: int = OPUS_PAYLOAD_TYPE
    local_rtp_ip: str | None = None
    local_rtp_port: int | None = None
    contact_endpoint: SipEndpoint | None = None
    via_host: str | None = None
    via_port: int | None = None
    # Source address of the datagram this call arrived on. None for calls we placed.
    peer_address: Tuple[str, int] | None = None
    # OPUS channels to send, from the caller's offer. Calls we placed stay stereo.
    opus_channels: int = 2
    local_cseq: int = 0

    @property
    def call_id(self) -> str:
        header = get_header(self.headers, "call-id")
        if header is None:
            raise VoipError("Missing SIP Call-ID")
        return header[1]

    @property
    def caller_rtcp_port(self) -> int:
        """Real-time Transport Control Protocol (RTCP) port."""
        return self.caller_rtp_port + 1

    @property
    def caller_uri_host(self) -> str:
        """Get the host part of the caller's SIP URI.

        This is the URI the caller presented, which need not match the address
        the call arrived from. Use peer_address for that.
        """
        return self.caller_endpoint.host

    @property
    def caller_ip(self) -> str:
        """Deprecated alias of caller_uri_host, which is not an address."""
        return self.caller_uri_host

    @property
    def caller_sip_port(self) -> int:
        """SIP port of caller."""
        return self.caller_endpoint.port

    @property
    def contact_host(self) -> str | None:
        """Get host address of contact header."""
        return self.contact_endpoint.host if self.contact_endpoint is not None else None

    @property
    def contact_port(self) -> int | None:
        """SIP port of contact header."""
        return self.contact_endpoint.port if self.contact_endpoint is not None else None

    @property
    def local_rtcp_port(self) -> int | None:
        """Get the local RTCP port."""
        return self.local_rtp_port + 1 if self.local_rtp_port is not None else None


# Registration lifetime granted when a REGISTER asks for none, in seconds
_REGISTER_EXPIRES = 3600


@dataclass
class RegistrationInfo:
    """Information gathered from a REGISTER message."""

    # From header: the same URI identifies the caller when this phone places a call
    caller_endpoint: SipEndpoint
    # None when the request only queries or removes all bindings
    contact_endpoint: SipEndpoint | None
    headers: dict[str, str]
    # Source address of the datagram the REGISTER arrived on
    peer_address: Tuple[str, int]
    # Seconds the registration lasts. 0 removes it.
    expires: int


@dataclass
class RtpInfo:
    """Information about the RTP transport used for the call audio."""

    rtp_ip: str | None
    rtp_port: int | None
    payload_type: int | None


def get_sip_endpoint(
    host: str,
    port: Optional[int] = None,
    scheme: Optional[str] = "sip",
    username: Optional[str] = None,
    description: Optional[str] = None,
    uri_parameters: Optional[dict[str, str]] = None,
    uri_headers: Optional[dict[str, str]] = None,
    header_parameters: Optional[dict[str, str]] = None,
) -> SipEndpoint:
    uri = f"{scheme}:"
    if username:
        uri += f"{username}@"
    uri += host
    if port:
        uri += f":{port}"
    if uri_parameters:
        for key, value in uri_parameters.items():
            if value:
                uri += f";{key}={value}"
            else:
                uri += f";{key}"
    if uri_headers:
        parts = [f"{key}={value}" for key, value in uri_headers.items()]
        uri += "?" + "&".join(parts)
    if description:
        uri = f'"{description}" <{uri}>'
    if header_parameters:
        for key, value in header_parameters.items():
            if value:
                uri += f";{key}={value}"
            else:
                uri += f";{key}"
    return SipEndpoint(uri)


def parse_via_header(value: str) -> Optional[Tuple[str, int]]:
    """Parse the host and port from a Via header."""
    pattern = re.compile(r"SIP/2\.0/\w+\s+(?P<host>[^:;\s]+)(?::(?P<port>\d+))?")
    match = pattern.search(value)
    if not match:
        return None

    host = match.group("host")
    port_str = match.group("port")
    port = int(port_str) if port_str is not None else SIP_PORT
    return host, port


_REQUEST_URI_HOST = re.compile(
    r"\w+:(?:[^@]*@)?(?P<host>\[[^\]]*\]|[^:;?\[\]]+)(?::\d+)?(?:[;?].*)?"
)
_HOSTNAME_LABEL = re.compile(r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)")


def parse_request_uri_host(request_uri: str) -> str:
    """Get the host of a Request-URI. Bracketed IPv6 hosts keep their brackets."""
    match = _REQUEST_URI_HOST.fullmatch(request_uri)
    if match is None:
        raise ValueError("Receiver URI did not match expected pattern")
    return match.group("host")


def is_hostname(host: str) -> bool:
    """Check if a string is a syntactically valid DNS hostname.

    This only checks the syntax. The name is never resolved.
    """
    labels = host.removesuffix(".").split(".")
    return (
        len(host) <= 253
        and all(_HOSTNAME_LABEL.fullmatch(label) for label in labels)
        # Keeps malformed IPv4 literals such as 192.168.1.999 out
        and not labels[-1].isdigit()
    )


def parse_incoming_via(
    headers: dict[str, str], fallback: SipEndpoint
) -> Tuple[str, int]:
    """Parse the Via of a received message, falling back to the contact endpoint.

    A Via host that is not an IP literal is discarded rather than carried: a name
    handed to sendto() would be resolved on the event loop.
    """
    via_header = headers.get("via")
    if via_header is not None and (via_result := parse_via_header(via_header)):
        via_host, via_port = via_result
        if is_ipv4_address(via_host):
            return via_host, via_port
        _LOGGER.debug("Ignoring Via host that is not an IPv4 address: %s", via_host)
    return fallback.host, fallback.port


def get_response_address(call_info: CallInfo) -> Tuple[str, int]:
    """Get the address a response to this call should be sent to.

    For a received call the transport source is authoritative: Via and Contact
    carry whatever the sender put in them, which need not be reachable or even
    correct. Via contributes only its port, and only when its host agrees with
    where the datagram came from, following the RFC 3261 "received" rule.
    """
    if call_info.peer_address is not None:
        peer_host, peer_port = call_info.peer_address
        if call_info.via_port and call_info.via_host == peer_host:
            return peer_host, call_info.via_port
        return peer_host, peer_port

    # A call we placed: the destination came from configuration rather than from
    # the network, and no datagram has been received against it yet.
    return (
        call_info.via_host or call_info.contact_host or call_info.caller_uri_host,
        call_info.via_port or call_info.contact_port or call_info.caller_sip_port,
    )


def get_response_host(call_info: CallInfo) -> str:
    return get_response_address(call_info)[0]


def get_response_port(call_info: CallInfo) -> int:
    return get_response_address(call_info)[1]


def get_rtp_info(body: str) -> RtpInfo:
    body_lines = body.splitlines()
    rtp_ip = None
    rtp_port = None
    opus_payload_type = None
    opus_payload_types_detected = []
    for line in body_lines:
        line = line.strip()
        if not line:
            continue

        key, _, value = line.partition("=")
        if key == "m":
            parts = value.split()
            if parts[0] == "audio":
                rtp_port = int(parts[1])
        elif key == "c":
            parts = value.split()
            if len(parts) > 2:
                rtp_ip = parts[2]
        elif key == "a" and value.startswith("rtpmap:"):
            # a=rtpmap:123 opus/48000/2
            codec_str = value.split(":", maxsplit=1)[1]
            codec_parts = codec_str.split()
            if (len(codec_parts) > 1) and (codec_parts[1].lower().startswith("opus")):
                opus_payload_types_detected.append(int(codec_parts[0]))
                _LOGGER.debug("Detected OPUS payload type as %s", opus_payload_type)

    if len(opus_payload_types_detected) > 0:
        opus_payload_type = opus_payload_types_detected[0]
        _LOGGER.debug("Using first detected payload type: %s", opus_payload_type)
    else:
        opus_payload_type = OPUS_PAYLOAD_TYPE
        _LOGGER.debug("Using default payload type: %s", opus_payload_type)

    return RtpInfo(rtp_ip=rtp_ip, rtp_port=rtp_port, payload_type=opus_payload_type)


def get_opus_channels(body: str, payload_type: int) -> int:
    """Get the OPUS channels to send to the receiver of an SDP body.

    Mono unless the a=fmtp line of the payload type has stereo=1 (RFC 7587).
    """
    fmtp_type = f"a=fmtp:{payload_type}"
    for line in body.splitlines():
        # a=fmtp:123 maxplaybackrate=16000; stereo=1
        parts = line.split(maxsplit=1)
        if len(parts) != 2 or parts[0] != fmtp_type:
            continue
        for param in parts[1].split(";"):
            key, _, value = param.partition("=")
            if key.strip().lower() == "stereo":
                return 2 if value.strip() == "1" else 1
    return 1


def get_offered_opus_audio(body: str) -> tuple[int, int] | None:
    """Get the RTP port and OPUS payload type of the first OPUS audio offered.

    Only formats listed on an enabled m=audio line count, in the order of
    preference that line gives. An rtpmap belongs to the media section it
    appears in, and OPUS always has a 48 kHz clock (RFC 7587).
    """
    sections: list[tuple[str, int, list[str], dict[str, str]]] = []
    for line in body.splitlines():
        key, _, value = line.strip().partition("=")
        if key == "m":
            parts = value.split()
            if len(parts) >= 4 and parts[1].isdigit() and parts[2] == "RTP/AVP":
                sections.append((parts[0], int(parts[1]), parts[3:], {}))
            else:
                sections.append(("", 0, [], {}))
        elif key == "a" and value.startswith("rtpmap:") and sections:
            # a=rtpmap:123 opus/48000/2
            codec_parts = value.split(":", maxsplit=1)[1].split()
            if len(codec_parts) > 1:
                sections[-1][3][codec_parts[0]] = codec_parts[1].lower()

    for media, port, formats, rtpmaps in sections:
        # Port 0 declines the stream (RFC 3264)
        if media != "audio" or not 0 < port <= 65535:
            continue
        for payload_type in formats:
            encoding = rtpmaps.get(payload_type, "")
            if (
                payload_type.isdigit()
                and int(payload_type) < 128
                and encoding in ("opus/48000", "opus/48000/2")
            ):
                return port, int(payload_type)
    return None


def get_header(headers: dict[str, str], name: str) -> tuple[str, str] | None:
    """Get a header entry using a case insensitive key comparison."""
    return next(((k, v) for k, v in headers.items() if k.lower() == name.lower()), None)


def _via(endpoint: SipEndpoint) -> str:
    return f"SIP/2.0/UDP {endpoint.host}:{endpoint.port};branch=z9hG4bK{secrets.token_hex(12)}"


@dataclass
class _OutgoingInvite:
    call: CallInfo
    uri: str
    via: str
    cseq: int
    ack_via: str | None = None
    expired: asyncio.TimerHandle | None = None
    on_answer: Callable[[CallInfo], None] | None = None
    on_end: Callable[[int | None], None] | None = None


class SipDatagramProtocol(asyncio.DatagramProtocol, ABC):
    """UDP server for the Session Initiation Protocol (SIP)."""

    def __init__(self, sdp_info: SdpInfo, advertised_ip: str | None = None) -> None:
        """Set up SIP server.

        advertised_ip is the IPv4 address put in the SDP answer of incoming
        calls. Set it when the address the caller reaches us on differs from
        the one in the Request-URI, such as behind NAT or a container port
        mapping.
        """
        if advertised_ip is not None and not is_ipv4_address(advertised_ip):
            raise ValueError(f"Advertised IP is not an IPv4 address: {advertised_ip}")
        self.sdp_info = sdp_info
        self.advertised_ip = advertised_ip
        self.transport = None
        self._outgoing_calls: dict[str, _OutgoingInvite] = {}
        self._tag_key = secrets.token_bytes(16)
        self.remote_hangup_callback: Callable[[CallInfo], None] | None = None

    def outgoing_call(
        self,
        source: SipEndpoint,
        destination: SipEndpoint,
        rtp_port: int,
        contact: Optional[SipEndpoint] = None,
        *,
        on_answer: Callable[[CallInfo], None] | None = None,
        on_end: Callable[[int | None], None] | None = None,
    ) -> CallInfo:
        """Make an outgoing call from the given source endpoint to the destination and contact endpoint, using the rtp_port for the local RTP port of the call.

        With on_answer, the caller owns the call and its media: the answer goes
        to on_answer instead of on_call(), and on_hangup() and
        remote_hangup_callback are not called for it. on_end gets the status
        of a rejection, or None when the call ends in another way.
        """
        if self.transport is None:
            raise RuntimeError("No transport available for outgoing call.")

        session_id = str(time.monotonic_ns())
        session_version = session_id
        call_id = session_id
        via = _via(source)
        cseq = secrets.randbelow(2**30) + 1
        local_endpoint = SipEndpoint(f"{source.name_addr};tag={secrets.token_hex(8)}")

        sdp_lines = [
            "v=0",
            f"o={source.username} {session_id} {session_version} IN IP4 {source.host}",
            "s=Talk",
            f"c=IN IP4 {source.host}",
            "t=0 0",
            f"m=audio {rtp_port} RTP/AVP 123 96 101 103 104",
            "a=sendrecv",
            "a=rtpmap:96 opus/48000/2",
            "a=fmtp:96 useinbandfec=0",
            "a=rtpmap:123 opus/48000/2",
            "a=fmtp:123 maxplaybackrate=16000",
            "a=rtpmap:101 telephone-event/48000",
            "a=rtpmap:103 telephone-event/16000",
            "a=rtpmap:104 telephone-event/8000",
            "a=ptime:20",
            "",
        ]
        sdp_text = _CRLF.join(sdp_lines)
        sdp_bytes = sdp_text.encode("utf-8")

        invite_lines = [
            f"INVITE {destination.uri} SIP/2.0",
            f"Via: {via}",
            f"From: {local_endpoint.sip_header}",
            f"Contact: {source.name_addr}",
            f"To: {destination.name_addr}",
            f"Call-ID: {call_id}",
            f"CSeq: {cseq} INVITE",
            "Max-Forwards: 70",
            f"User-Agent: {VOIP_UTILS_AGENT} 1.0",
            "Allow: INVITE, ACK, OPTIONS, CANCEL, BYE, SUBSCRIBE, NOTIFY, INFO, REFER, UPDATE",
            "Accept: application/sdp, application/dtmf-relay",
            "Content-Type: application/sdp",
            f"Content-Length: {len(sdp_bytes)}",
            "",
        ]
        invite_text = _CRLF.join(invite_lines) + _CRLF
        invite_bytes = invite_text.encode("utf-8")

        msg_bytes = invite_bytes + sdp_bytes

        _LOGGER.debug(msg_bytes)

        self.transport.sendto(
            msg_bytes,
            (
                contact.host if contact and contact.host else destination.host,
                contact.port if contact and contact.port else destination.port,
            ),
        )

        invite_msg = SipMessage.parse_sip(invite_text, False)

        call = CallInfo(
            caller_endpoint=destination,
            local_endpoint=local_endpoint,
            caller_rtp_port=rtp_port,
            server_ip=source.host,
            headers=invite_msg.headers,
            contact_endpoint=contact,
            local_cseq=cseq,
        )
        self._outgoing_calls[call_id] = _OutgoingInvite(
            call, destination.uri, via, cseq, on_answer=on_answer, on_end=on_end
        )
        return call

    def hang_up(self, call_info: CallInfo):
        """Hang up the call when finished"""
        invite = self._outgoing_calls.get(call_info.call_id)
        self._send_bye(call_info)
        if invite is not None and invite.on_answer is not None:
            # The peer may have sent its own BYE before our BYE arrived.
            invite.on_end = None
            self._expire_invite(call_info.call_id, invite)
            return
        self._end_outgoing_call(call_info.call_id)
        self.on_hangup(call_info)

    def _send_bye(self, call_info: CallInfo):
        if self.transport is None:
            raise RuntimeError("No transport available for sending hangup.")

        call_id = call_info.call_id
        call_info.local_cseq += 1
        target = call_info.contact_endpoint if call_info.peer_address else None
        via_endpoint = call_info.local_endpoint
        if call_info.peer_address and call_info.local_rtp_port is None:
            via_endpoint = self._local_contact(call_info)
        bye_lines = [
            f"BYE {(target or call_info.caller_endpoint).uri} SIP/2.0",
            f"Via: {_via(via_endpoint)}",
            f"From: {call_info.local_endpoint.sip_header}",
            f"To: {call_info.caller_endpoint.sip_header}",
            f"Call-ID: {call_id}",
            f"CSeq: {call_info.local_cseq} BYE",
            "Max-Forwards: 70",
            f"User-Agent: {VOIP_UTILS_AGENT} 1.0",
            "Content-Length: 0",
            "",
        ]
        _LOGGER.debug("Hanging up...")
        bye_text = _CRLF.join(bye_lines) + _CRLF
        bye_bytes = bye_text.encode("utf-8")
        self.transport.sendto(bye_bytes, get_response_address(call_info))

    def cancel_call(self, call_info: CallInfo):
        """Cancel an outgoing call while it's still ringing."""
        if self.transport is None:
            raise RuntimeError("No transport available for sending cancel.")
        if call_info.local_rtp_port is not None:
            self.hang_up(call_info)
            return

        required_headers = ("via", "from", "to", "call-id")

        cancel_headers = [
            f"{k}: {v}"
            for k, v in call_info.headers.items()
            if k.lower() in required_headers
        ]

        cseq_header, cseq_value = get_header(call_info.headers, "cseq")
        cseq_num = cseq_value.split()[0]

        cancel_lines = (
            [f"CANCEL {call_info.caller_endpoint.uri} SIP/2.0"]
            + cancel_headers
            + [
                f"{cseq_header}: {cseq_num} CANCEL",
                "Max-Forwards: 70",
                f"User-Agent: {VOIP_UTILS_AGENT} 1.0",
                "Content-Length: 0",
                "",
            ]
        )
        _LOGGER.debug("Canceling call...")
        cancel_text = _CRLF.join(cancel_lines) + _CRLF
        cancel_bytes = cancel_text.encode("utf-8")

        self.transport.sendto(cancel_bytes, get_response_address(call_info))

        call_id = call_info.call_id
        if invite := self._outgoing_calls.get(call_id):
            invite.on_end = None
            self._expire_invite(call_id, invite)
            if invite.on_answer is not None:
                return
        self.on_hangup(call_info)

    def _expire_invite(self, call_id: str, invite: _OutgoingInvite):
        """Keep the transaction long enough to ACK retransmitted final responses."""
        if invite.expired is None:
            invite.expired = asyncio.get_running_loop().call_later(
                32, self._end_outgoing_call, call_id
            )

    @staticmethod
    def _notify_end(invite: _OutgoingInvite, status: int | None) -> None:
        """Call on_end of an owned call once."""
        on_end, invite.on_end = invite.on_end, None
        if on_end is not None:
            on_end(status)

    def _end_outgoing_call(self, call_id: str):
        """Register the end of an outgoing call."""
        if (invite := self._outgoing_calls.pop(call_id, None)) and invite.expired:
            invite.expired.cancel()

    def connection_made(self, transport):
        """Server ready."""
        self.transport = transport

    def _is_own_address(self, addr) -> bool:
        """Return whether a datagram source is the address we listen on.

        Responding to one would put the server in a message loop with itself.
        Only an exact match is caught here: bound to a wildcard we cannot tell
        our own interface addresses apart from a peer's, so callers that can
        enumerate them should check as well.
        """
        if self.transport is None:
            return False
        sockname = self.transport.get_extra_info("sockname")
        if not sockname or sockname[0] in ("", "0.0.0.0", "::"):
            return False
        return tuple(sockname[:2]) == tuple(addr[:2])

    def datagram_received(self, data: bytes, addr):
        """Handle INVITE SIP messages."""
        try:
            if self.transport is None:
                _LOGGER.warning("No transport for exchanging SIP message")
                return

            caller_ip, caller_sip_port = addr
            if self._is_own_address(addr):
                _LOGGER.warning("Dropping SIP message from our own address: %s", addr)
                return

            if not data.strip():
                # Keep-alive of only CRLFs, which phones like Yealink send
                # every 30 s to keep NAT bindings open (RFC 5626)
                return

            message = data.decode("utf-8")
            smsg = SipMessage.parse_sip(message)
            _LOGGER.debug(
                "Received datagram protocol=[%s], method=[%s], ruri=[%s], code=[%s], reason=[%s], headers=[%s], body=[%s]",
                smsg.protocol,
                smsg.method,
                smsg.request_uri,
                smsg.code,
                smsg.reason,
                smsg.headers,
                smsg.body,
            )
            method = smsg.method
            if method is not None:
                method = method.lower()

            if method == "invite":
                # An invite message means someone called HA
                _LOGGER.debug("Received invite message")
                if not smsg.request_uri:
                    raise ValueError("Empty receiver URI")

                caller_endpoint = None
                # The From header should give us the URI used for identifying the device
                if smsg.headers.get("from") is not None:
                    caller_endpoint = SipEndpoint(smsg.headers.get("from", ""))
                # We can try using the Contact header as a fallback
                elif smsg.headers.get("contact") is not None:
                    caller_endpoint = SipEndpoint(smsg.headers.get("contact", ""))
                # If all else fails try to generate a URI based on the IP and port from the address the message came from
                else:
                    caller_endpoint = get_sip_endpoint(caller_ip, port=caller_sip_port)

                # We need to get the URI needed for initiating messages to the device from the Contact header
                if smsg.headers.get("contact") is not None:
                    contact_endpoint = SipEndpoint(smsg.headers.get("contact", ""))
                # If all else fails try to generate a URI based on the IP and port from the address the message came from
                else:
                    contact_endpoint = get_sip_endpoint(caller_ip, port=caller_sip_port)

                # We need to get the URI needed for sending replies to the device from the Via header
                via_host, via_port = parse_incoming_via(smsg.headers, contact_endpoint)

                local_endpoint = None
                if smsg.headers.get("to") is not None:
                    local_endpoint = SipEndpoint(smsg.headers.get("to", ""))
                else:
                    local_ip, local_port = self.transport.get_extra_info("sockname")
                    local_endpoint = get_sip_endpoint(local_ip, port=local_port)

                _LOGGER.debug("Incoming call from endpoint=%s", caller_endpoint)

                server_ip = self._incoming_server_ip(smsg.request_uri, addr)

                # See: https://datatracker.ietf.org/doc/html/rfc4566
                offer = get_offered_opus_audio(smsg.body)
                caller_rtp_port, opus_payload_type = offer or (0, OPUS_PAYLOAD_TYPE)
                call_info = CallInfo(
                    caller_endpoint=caller_endpoint,
                    local_endpoint=local_endpoint,
                    caller_rtp_port=caller_rtp_port,
                    server_ip=server_ip,
                    headers=smsg.headers,
                    opus_payload_type=opus_payload_type,
                    contact_endpoint=contact_endpoint,
                    via_host=via_host,
                    via_port=via_port,
                    peer_address=addr,
                    opus_channels=get_opus_channels(smsg.body, opus_payload_type),
                )
                if offer is None:
                    # Audio in any other codec would reach the OPUS decoder
                    _LOGGER.warning(
                        "Rejecting call from %s: no OPUS audio offered",
                        caller_endpoint.uri,
                    )
                    self._reject_invite(call_info)
                    return

                invite = self._outgoing_calls.get(call_info.call_id)
                if invite is not None and invite.on_answer is not None:
                    # A re-INVITE in a dialog whose media the caller owns. A
                    # rejection keeps the session as it is (RFC 3261 14.2).
                    self._reject_invite(call_info)
                    return

                _LOGGER.debug("Detected OPUS payload type as %s", opus_payload_type)
                self.on_call(call_info)
            elif method is None:
                self._handle_invite_response(smsg, addr)
            elif method == "register":
                self._answer_register(smsg, addr)
            elif method == "bye":
                # Acknowlege the BYE message when the remote party hangs up
                _LOGGER.debug("Received BYE message: %s", message)
                if self.transport is None:
                    _LOGGER.debug("Skipping message: %s", message)
                    return

                # The From header should give us the URI used for sending SIP messages to the device
                if smsg.headers.get("from") is not None:
                    caller_endpoint = SipEndpoint(smsg.headers.get("from", ""))
                # We can try using the Contact header as a fallback
                elif smsg.headers.get("contact") is not None:
                    caller_endpoint = SipEndpoint(smsg.headers.get("contact", ""))
                # If all else fails try to generate a URI based on the IP and port from the address the message came from
                else:
                    caller_endpoint = get_sip_endpoint(caller_ip, port=caller_sip_port)

                # We need to get the URI needed for initiating messages to the device from the Contact header
                if smsg.headers.get("contact") is not None:
                    contact_endpoint = SipEndpoint(smsg.headers.get("contact", ""))
                # If all else fails try to generate a URI based on the IP and port from the address the message came from
                else:
                    contact_endpoint = get_sip_endpoint(caller_ip, port=caller_sip_port)

                # We need to get the URI needed for sending replies to the device from the Via header
                via_host, via_port = parse_incoming_via(smsg.headers, contact_endpoint)

                local_endpoint = None
                if smsg.headers.get("to") is not None:
                    local_endpoint = SipEndpoint(smsg.headers.get("to", ""))
                else:
                    local_ip, local_port = self.transport.get_extra_info("sockname")
                    local_endpoint = get_sip_endpoint(local_ip, port=local_port)

                _LOGGER.debug("Incoming BYE from endpoint=%s", caller_endpoint)

                # Acknowledge the BYE message, otherwise the phone will keep sending it
                rtp_info = get_rtp_info(smsg.body)
                remote_rtp_ip = rtp_info.rtp_ip
                remote_rtp_port = rtp_info.rtp_port
                opus_payload_type = rtp_info.payload_type
                invite = self._outgoing_calls.get(smsg.headers["call-id"])
                ok_lines = [
                    "SIP/2.0 200 OK",
                    f"Via: {smsg.headers['via']}",
                    f"From: {smsg.headers['from']}",
                    f"To: {smsg.headers['to']}",
                    f"Call-ID: {smsg.headers['call-id']}",
                    f"CSeq: {smsg.headers['cseq']}",
                    f"User-Agent: {VOIP_UTILS_AGENT} 1.0",
                    "Content-Length: 0",
                    "",
                ]
                ok_text = _CRLF.join(ok_lines) + _CRLF
                ok_bytes = ok_text.encode("utf-8")

                call_info = CallInfo(
                    caller_endpoint=caller_endpoint,
                    local_endpoint=local_endpoint,
                    caller_rtp_port=remote_rtp_port,
                    server_ip=remote_rtp_ip,
                    headers=smsg.headers,
                    contact_endpoint=contact_endpoint,
                    via_host=via_host,
                    via_port=via_port,
                    peer_address=addr,
                )
                # We should probably tell the associated RTP server to shutdown at this point, assuming we aren't reusing it for other calls
                _LOGGER.debug("Sending OK for BYE message: %s", ok_text)
                self.transport.sendto(ok_bytes, get_response_address(call_info))
                # The transport might be used for incoming calls
                # as well, so we should leave it open.

                if invite is not None and invite.on_answer is not None:
                    self._expire_invite(call_info.call_id, invite)
                    self._notify_end(invite, None)
                    return

                # Cleanup any necessary call state
                self._end_outgoing_call(call_info.call_id)
                self.on_hangup(call_info)
                if self.remote_hangup_callback is not None:
                    self.remote_hangup_callback(call_info)

        except Exception:
            _LOGGER.exception("Unexpected error handling SIP message")

    def _incoming_server_ip(self, request_uri: str, addr: Tuple[str, int]) -> str:
        """Get our IPv4 address for the SDP answer to an incoming INVITE."""
        host = parse_request_uri_host(request_uri)
        host_is_ipv4 = is_ipv4_address(host)
        if not host_is_ipv4 and not is_hostname(host):
            raise VoipError(f"Invalid IPv4 address or hostname in {request_uri}")
        if self.advertised_ip is not None:
            return self.advertised_ip
        if host_is_ipv4:
            return host

        # The caller chose the name, so it is not resolved. Use the address the
        # INVITE arrived on instead.
        if local_ip := self._local_ipv4_for(addr):
            return local_ip
        raise VoipError(
            f"No local IPv4 address for hostname in {request_uri}; set advertised_ip"
        )

    def _local_ipv4_for(self, addr: Tuple[str, int]) -> str | None:
        """Get the local IPv4 address that datagrams to addr leave from."""
        if self.transport is not None:
            sockname = self.transport.get_extra_info("sockname")
            if sockname and sockname[0] != "0.0.0.0" and is_ipv4_address(sockname[0]):
                return sockname[0]

        if not is_ipv4_address(addr[0]):
            return None

        # Connecting a UDP socket only selects a route. It sends nothing.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            try:
                sock.connect(addr[:2])
                local_ip = sock.getsockname()[0]
            except OSError:
                return None
        return local_ip if local_ip != "0.0.0.0" else None

    def _reject_invite(self, call_info: CallInfo):
        """Send 488 Not Acceptable Here for an INVITE whose offer we cannot use."""
        if self.transport is None:
            return

        headers = call_info.headers
        to_header = self._tagged_to(headers)
        reject_lines = [
            "SIP/2.0 488 Not Acceptable Here",
            f"Via: {headers['via']}",
            f"From: {headers['from']}",
            f"To: {to_header}",
            f"Call-ID: {headers['call-id']}",
            f"CSeq: {headers['cseq']}",
            f'Warning: 305 {call_info.server_ip} "Incompatible media format"',
            f"User-Agent: {VOIP_UTILS_AGENT} 1.0",
            "Content-Length: 0",
            "",
            "",
        ]
        self.transport.sendto(
            _CRLF.join(reject_lines).encode("utf-8"), get_response_address(call_info)
        )

    def _handle_invite_response(self, response: SipMessage, addr: Tuple[str, int]):
        if self.transport is None:
            return
        headers = response.headers
        call_id = headers.get("call-id", "")
        invite = self._outgoing_calls.get(call_id)
        if not invite or headers.get("cseq", "").split() != [
            str(invite.cseq),
            "INVITE",
        ]:
            return
        status = int(response.code or 0)
        if not 200 <= status < 700:
            return

        call = invite.call
        accepted = status < 300
        target = (
            SipEndpoint(headers["contact"])
            if accepted and "contact" in headers
            else None
        )
        if accepted and invite.ack_via is None:
            invite.ack_via = _via(call.local_endpoint)
        ack = [
            f"ACK {target.uri if target else invite.uri} SIP/2.0",
            f"Via: {invite.ack_via if accepted else invite.via}",
            f"From: {call.local_endpoint.sip_header}",
            f"To: {headers['to']}",
            f"Call-ID: {call_id}",
            f"CSeq: {invite.cseq} ACK",
            "Max-Forwards: 70",
            "Content-Length: 0",
            "",
            "",
        ]
        self.transport.sendto(_CRLF.join(ack).encode(), addr)

        if not accepted:
            self._expire_invite(call_id, invite)
            self._notify_end(invite, status)
            return
        if call.local_rtp_port is not None:
            return

        call.caller_endpoint = SipEndpoint(headers["to"])
        call.contact_endpoint = target
        call.peer_address = addr
        call.headers = headers
        call.local_rtp_ip = call.local_endpoint.host
        call.local_rtp_port = call.caller_rtp_port
        if invite.expired:
            self._send_bye(call)
            return

        rtp = get_rtp_info(response.body)
        audio = get_offered_opus_audio(response.body)
        if not rtp.rtp_ip or audio is None:
            _LOGGER.warning("No usable audio in SIP answer")
            self._send_bye(call)
            self._expire_invite(call_id, invite)
            self._notify_end(invite, None)
            return
        call.caller_rtp_port, call.opus_payload_type = audio
        call.server_ip = rtp.rtp_ip
        if invite.on_answer is not None:
            invite.on_answer(call)
        else:
            self.on_call(call)

    @abstractmethod
    def on_call(self, call_info: CallInfo):
        """Handle incoming calls."""

    def on_hangup(self, call_info: CallInfo):
        """Handle the end of a call."""

    def is_valid_registration(self, registration: RegistrationInfo) -> bool:
        """Return True to accept a REGISTER. Registrations are refused by default.

        Phones such as Yealink place no call at all, not even to an IP address,
        until their account is registered. Override this to let them register.
        """
        return False

    def _answer_register(self, smsg: SipMessage, addr: Tuple[str, int]) -> None:
        """Answer a REGISTER with 200 OK, or 403 Forbidden if it is not valid.

        Only the binding the request asks for is confirmed. No bindings are
        stored, so calls to the phone keep using the address configured for it.
        """
        assert self.transport is not None
        from_header = smsg.headers.get("from")
        if not from_header:
            raise VoipError("REGISTER without From header")

        contact = smsg.headers.get("contact")
        contact_endpoint = (
            SipEndpoint(contact) if contact and contact.strip() != "*" else None
        )
        expires_str = smsg.headers.get("expires", "")
        if contact_endpoint is not None and contact_endpoint.header_parameters:
            # A Contact expires parameter overrides the Expires header (RFC 3261 10.2.1.1)
            expires_str = contact_endpoint.header_parameters.get("expires", expires_str)
        expires = (
            int(expires_str) if expires_str.strip().isdigit() else _REGISTER_EXPIRES
        )

        registration = RegistrationInfo(
            caller_endpoint=SipEndpoint(from_header),
            contact_endpoint=contact_endpoint,
            headers=smsg.headers,
            peer_address=addr,
            expires=expires,
        )
        valid_contact = contact != "*" or smsg.headers.get("expires") == "0"
        own_account = (
            SipEndpoint(smsg.headers["to"]).uri == registration.caller_endpoint.uri
        )
        accepted = (
            valid_contact and own_account and self.is_valid_registration(registration)
        )

        to_header = self._tagged_to(smsg.headers)
        status = "200 OK" if accepted else "403 Forbidden"
        if not valid_contact:
            status = "400 Bad Request"
        response_lines = [
            f"SIP/2.0 {status}",
            f"Via: {smsg.headers.get('via', '')}",
            f"From: {from_header}",
            f"To: {to_header}",
            f"Call-ID: {smsg.headers.get('call-id', '')}",
            f"CSeq: {smsg.headers.get('cseq', '')}",
        ]
        if accepted and contact_endpoint is not None and expires > 0:
            response_lines.append(
                f"Contact: <{contact_endpoint.uri}>;expires={expires}"
            )
        if accepted:
            response_lines.append(f"Expires: {expires}")
        response_lines += [f"User-Agent: {VOIP_UTILS_AGENT} 1.0", "Content-Length: 0"]
        response_bytes = (_CRLF.join(response_lines) + _CRLF + _CRLF).encode("utf-8")

        # The same rule as responses to calls: the transport source wins, and
        # Via gives only its port when its host matches that source.
        response_address = addr
        via = parse_via_header(smsg.headers.get("via", ""))
        if via is not None and via[0] == addr[0]:
            response_address = (addr[0], via[1])

        _LOGGER.debug(
            "%s REGISTER from %s for %s",
            "Accepted" if accepted else "Refused",
            addr,
            registration.caller_endpoint.uri,
        )
        self.transport.sendto(response_bytes, response_address)

    def _tagged_to(self, headers: dict[str, str]) -> str:
        to_header = headers["to"]
        if "tag" in (SipEndpoint(to_header).header_parameters or {}):
            return to_header
        # A retransmitted request must receive the same To tag.
        dialog = "\x00".join((headers["call-id"], headers["from"], to_header)).encode()
        tag = hashlib.blake2s(dialog, key=self._tag_key, digest_size=8).hexdigest()
        return f"{to_header};tag={tag}"

    def _local_contact(self, call: CallInfo) -> SipEndpoint:
        """Get the local signaling address for an incoming dialog."""
        assert self.transport is not None
        sockname = self.transport.get_extra_info("sockname")
        sip_port = (
            sockname[1] if isinstance(sockname, tuple) else call.local_endpoint.port
        )
        return get_sip_endpoint(
            call.server_ip, sip_port, username=call.local_endpoint.username
        )

    def answer(
        self,
        call_info: CallInfo,
        server_rtp_port: int,
    ):
        """Send OK message to caller with our IP and RTP port."""
        if self.transport is None:
            return

        # SDP = Session Description Protocol
        # See: https://datatracker.ietf.org/doc/html/rfc2327
        body_lines = [
            "v=0",
            f"o={self.sdp_info.username} {self.sdp_info.id} 1 IN IP4 {call_info.server_ip}",
            f"s={self.sdp_info.session_name}",
            f"c=IN IP4 {call_info.server_ip}",
            "t=0 0",
            f"m=audio {server_rtp_port} RTP/AVP {call_info.opus_payload_type}",
            f"a=rtpmap:{call_info.opus_payload_type} opus/48000/2",
            "a=ptime:20",
            "a=maxptime:150",
            "a=sendrecv",
            "",
        ]
        body = _CRLF.join(body_lines)

        to_header = SipEndpoint(self._tagged_to(call_info.headers))
        call_info.local_endpoint = to_header
        response_headers = {
            "Via": call_info.headers["via"],
            "From": call_info.headers["from"],
            "To": to_header.sip_header,  # Append the tag if necessary
            "Call-ID": call_info.headers["call-id"],
            "Content-Type": "application/sdp",
            "Content-Length": len(body),
            "CSeq": call_info.headers["cseq"],
            "Contact": self._local_contact(call_info).name_addr,
            "User-Agent": f"{self.sdp_info.username} {self.sdp_info.id} {self.sdp_info.version}",
            "Allow": "INVITE, ACK, BYE, CANCEL, OPTIONS",
        }
        response_lines = ["SIP/2.0 200 OK"]

        for key, value in response_headers.items():
            response_lines.append(f"{key}: {value}")

        response_lines.append(_CRLF)
        response_str = _CRLF.join(response_lines) + body
        response_bytes = response_str.encode()

        response_host, response_port = get_response_address(call_info)

        self.transport.sendto(
            response_bytes,
            (response_host, response_port),
        )
        _LOGGER.debug(
            "Sent OK to ip=%s, port=%s with rtp_port=%s",
            response_host,
            response_port,
            server_rtp_port,
        )
