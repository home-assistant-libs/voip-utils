# VoIP Utils

Voice over IP utilities for the [voip integration](https://www.home-assistant.io/integrations/voip/).

## Containers and NAT

By default the operating system picks the RTP and RTCP ports of an incoming call, and the SDP answer advertises the IPv4 address from the INVITE Request-URI.

When a container or NAT publishes only some ports, or when callers reach Home Assistant on another address, set these options:

```python
protocol = VoipDatagramProtocol(
    sdp_info,
    valid_protocol_factory,
    advertised_ip="192.168.1.10",
    rtp_port_range=(10000, 10099),
)
```

- `rtp_port_range` is an inclusive range of UDP ports. Each incoming call takes an even RTP port and the RTCP port above it. Publish both ports of each pair with the same numbers inside and outside the container.
- `advertised_ip` is the IPv4 address that the SDP answer gives the caller. Without it, a Request-URI with a hostname, such as `sip:homeassistant@ha.local`, gets the address that the INVITE arrived on. voip-utils never resolves the hostname. Behind a container or NAT, that address is not reachable by the caller, so set `advertised_ip`.

Only IPv4 is supported. A Request-URI with an IPv6 address is ignored.

## Phone registration

Override `is_valid_registration(registration)` to accept SIP REGISTER for approved phones. The default response is 403 Forbidden. The hook receives the phone's SIP URI, contact, packet source and requested expiry. A SIP URI identifies the account the phone claims. It does not authenticate the phone. The library does not store a routing table for registered contacts.

## Remote hangup

Set `remote_hangup_callback` on the SIP protocol to receive the `CallInfo` when a remote SIP BYE ends a call.

## Call bridge

`CallBridge` calls two SIP endpoints from a `VoipDatagramProtocol` and relays the Opus audio between them.

```python
bridge = CallBridge(protocol, source, phone_a, phone_b, on_ended=on_ended)
await bridge.start()  # Raises CallBridgeError on rejection or timeout
...
bridge.hang_up()
```

`start()` returns when both phones answer. When either phone hangs up over SIP, the bridge hangs up the other phone and calls `on_ended`. Each phone must send Opus from the media address in its answer. The bridge forwards RTCP on the port above each RTP port. DTMF, hold and media renegotiation are unsupported.
