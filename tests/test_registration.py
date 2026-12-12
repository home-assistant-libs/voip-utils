"""Test answering SIP REGISTER requests."""

from unittest.mock import Mock

from voip_utils.sip import (
    CallInfo,
    RegistrationInfo,
    SdpInfo,
    SipDatagramProtocol,
    SipMessage,
)

_CRLF = "\r\n"
_PEER = ("192.168.1.50", 5060)
_LISTENER = ("192.168.1.10", 5060)
_PHONE_URI = "sip:phone@192.168.1.50"


def _register(
    via: str = f"SIP/2.0/UDP {_PEER[0]}:{_PEER[1]};branch=z9hG4bK1",
    contact: str = f"<sip:phone@{_PEER[0]}:{_PEER[1]}>",
    expires_header: str | None = None,
) -> bytes:
    """Build a REGISTER with the From URI the phone's INVITEs use."""
    lines = [
        f"REGISTER sip:{_LISTENER[0]}:{_LISTENER[1]} SIP/2.0",
        f"Via: {via}",
        f"From: <{_PHONE_URI}>;tag=111",
        f"To: <{_PHONE_URI}>",
        "Call-ID: reg1",
        "CSeq: 1 REGISTER",
        f"Contact: {contact}",
        *([expires_header] if expires_header else []),
        "Content-Length: 0",
        "",
        "",
    ]
    return _CRLF.join(lines).encode("utf-8")


def _invite() -> bytes:
    lines = [
        f"INVITE sip:homeassistant@{_LISTENER[0]}:{_LISTENER[1]} SIP/2.0",
        f"Via: SIP/2.0/UDP {_PEER[0]}:{_PEER[1]};branch=z9hG4bK2",
        f"From: <{_PHONE_URI}>;tag=222",
        f"Contact: <{_PHONE_URI}>",
        f"To: <sip:homeassistant@{_LISTENER[0]}>",
        "Call-ID: call1",
        "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
        "Content-Length: 0",
        "",
        "v=0",
        "s=Talk",
        "t=0 0",
        "m=audio 5004 RTP/AVP 123",
        "a=rtpmap:123 opus/48000/2",
        "",
    ]
    return _CRLF.join(lines).encode("utf-8")


class DefaultSipDatagramProtocol(SipDatagramProtocol):
    """Protocol that keeps the default registration policy."""

    def __init__(self, sdp_info: SdpInfo):
        super().__init__(sdp_info)
        self.calls: list[CallInfo] = []

    def on_call(self, call_info: CallInfo):
        self.calls.append(call_info)


class RegisteringSipDatagramProtocol(DefaultSipDatagramProtocol):
    """Protocol that accepts registrations from allowed URIs."""

    def __init__(self, sdp_info: SdpInfo, allowed: set[str]):
        super().__init__(sdp_info)
        self.allowed = allowed
        self.registrations: list[RegistrationInfo] = []

    def is_valid_registration(self, registration: RegistrationInfo) -> bool:
        self.registrations.append(registration)
        return registration.caller_endpoint.uri in self.allowed


def _connect(protocol: SipDatagramProtocol) -> Mock:
    transport = Mock()
    transport.get_extra_info.return_value = ("0.0.0.0", 5060)
    protocol.connection_made(transport)
    return transport


def _sent(transport: Mock) -> tuple[SipMessage, tuple[str, int]]:
    data, address = transport.sendto.call_args[0]
    return SipMessage.parse_sip(data.decode()), address


_SDP_INFO = SdpInfo("username", 5, "session", "version")


def test_register_is_refused_by_default():
    """Without is_valid_registration overridden, nobody can register."""
    protocol = DefaultSipDatagramProtocol(_SDP_INFO)
    transport = _connect(protocol)

    protocol.datagram_received(_register(), _PEER)

    response, address = _sent(transport)
    assert response.code == "403"
    assert response.reason == "Forbidden"
    assert address == _PEER
    assert response.headers["call-id"] == "reg1"
    assert response.headers["cseq"] == "1 REGISTER"
    assert ";tag=" in response.headers["to"]
    assert "contact" not in response.headers
    assert "expires" not in response.headers
    assert not protocol.calls


def test_register_is_accepted_when_valid():
    """Yealink phones only place calls from a registered account."""
    protocol = RegisteringSipDatagramProtocol(_SDP_INFO, {_PHONE_URI})
    transport = _connect(protocol)

    protocol.datagram_received(
        _register(
            f"SIP/2.0/UDP {_PEER[0]}:{_PEER[1]};branch=z9hG4bK1",
            f"<sip:phone@{_PEER[0]}:{_PEER[1]}>",
            "Expires: 1800",
        ),
        _PEER,
    )

    registration = protocol.registrations[0]
    assert registration.caller_endpoint.uri == _PHONE_URI
    assert registration.contact_endpoint is not None
    assert registration.contact_endpoint.host == _PEER[0]
    assert registration.peer_address == _PEER
    assert registration.expires == 1800

    response, address = _sent(transport)
    assert address == _PEER
    assert response.code == "200"
    assert response.headers["call-id"] == "reg1"
    assert response.headers["cseq"] == "1 REGISTER"
    assert response.headers["via"].endswith("branch=z9hG4bK1")
    assert response.headers["from"] == f"<{_PHONE_URI}>;tag=111"
    assert ";tag=" in response.headers["to"]
    assert response.headers["contact"] == (
        f"<sip:phone@{_PEER[0]}:{_PEER[1]}>;expires=1800"
    )
    assert response.headers["expires"] == "1800"
    assert not protocol.calls


def test_register_of_unknown_phone_is_refused():
    protocol = RegisteringSipDatagramProtocol(_SDP_INFO, {"sip:other@192.168.1.60"})
    transport = _connect(protocol)

    protocol.datagram_received(_register(), _PEER)

    response, _ = _sent(transport)
    assert response.code == "403"
    assert len(protocol.registrations) == 1


def test_register_without_expires_gets_the_default():
    protocol = RegisteringSipDatagramProtocol(_SDP_INFO, {_PHONE_URI})
    transport = _connect(protocol)

    protocol.datagram_received(_register(), _PEER)

    assert protocol.registrations[0].expires == 3600
    response, _ = _sent(transport)
    assert response.headers["expires"] == "3600"


def test_contact_expires_parameter_overrides_expires_header():
    protocol = RegisteringSipDatagramProtocol(_SDP_INFO, {_PHONE_URI})
    transport = _connect(protocol)

    protocol.datagram_received(
        _register(
            f"SIP/2.0/UDP {_PEER[0]}:{_PEER[1]};branch=z9hG4bK1",
            f"<sip:phone@{_PEER[0]}:{_PEER[1]}>;expires=600",
            "Expires: 1800",
        ),
        _PEER,
    )

    assert protocol.registrations[0].expires == 600
    response, _ = _sent(transport)
    assert response.headers["contact"] == (
        f"<sip:phone@{_PEER[0]}:{_PEER[1]}>;expires=600"
    )


def test_unregister_lists_no_binding():
    protocol = RegisteringSipDatagramProtocol(_SDP_INFO, {_PHONE_URI})
    transport = _connect(protocol)

    protocol.datagram_received(
        _register(
            f"SIP/2.0/UDP {_PEER[0]}:{_PEER[1]};branch=z9hG4bK1", "*", "Expires: 0"
        ),
        _PEER,
    )

    registration = protocol.registrations[0]
    assert registration.contact_endpoint is None
    assert registration.expires == 0
    response, _ = _sent(transport)
    assert response.code == "200"
    assert "contact" not in response.headers
    assert response.headers["expires"] == "0"


def test_wildcard_contact_requires_zero_expiry():
    protocol = RegisteringSipDatagramProtocol(_SDP_INFO, {_PHONE_URI})
    transport = _connect(protocol)
    protocol.datagram_received(_register(contact="*"), _PEER)
    response, _ = _sent(transport)
    assert response.code == "400"


def test_allowed_phone_cannot_register_another_account():
    protocol = RegisteringSipDatagramProtocol(_SDP_INFO, {_PHONE_URI})
    transport = _connect(protocol)
    request = _register().replace(b"To: <sip:phone@", b"To: <sip:other@")
    protocol.datagram_received(request, _PEER)
    response, _ = _sent(transport)
    assert response.code == "403"


def test_register_response_uses_via_port_from_the_source_host():
    """A phone that sends from another port gets the answer on its Via port."""
    protocol = RegisteringSipDatagramProtocol(_SDP_INFO, {_PHONE_URI})
    transport = _connect(protocol)

    protocol.datagram_received(
        _register(f"SIP/2.0/UDP {_PEER[0]}:5062;branch=z9hG4bK1"), (_PEER[0], 40000)
    )

    _, address = _sent(transport)
    assert address == (_PEER[0], 5062)


def test_register_response_ignores_via_host_of_another_address():
    """Via is set by the sender. A host other than the source is not trusted."""
    protocol = DefaultSipDatagramProtocol(_SDP_INFO)
    transport = _connect(protocol)

    protocol.datagram_received(
        _register("SIP/2.0/UDP 203.0.113.9:5070;branch=z9hG4bK1"), _PEER
    )

    _, address = _sent(transport)
    assert address == _PEER


def test_register_and_invite_identify_the_phone_alike():
    """A phone's REGISTER and INVITE give the same URI, so one device matches both."""
    protocol = RegisteringSipDatagramProtocol(_SDP_INFO, {_PHONE_URI})
    _connect(protocol)

    protocol.datagram_received(_register(), _PEER)
    protocol.datagram_received(_invite(), _PEER)

    assert protocol.calls[0].caller_endpoint.uri == (
        protocol.registrations[0].caller_endpoint.uri
    )
