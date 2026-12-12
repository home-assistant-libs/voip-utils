"""Utility for converting audio to/from RTP + OPUS packets."""

try:
    # Use built-in audioop until it's removed in Python 3.13
    import audioop  # pylint: disable=deprecated-module
except ImportError:
    from . import pyaudioop as audioop  # type: ignore[no-redef]

import logging
import random
import struct
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

import opuslib_next as opuslib

from .const import OPUS_PAYLOAD_TYPE
from .error import RtpError

_LOGGER = logging.getLogger(__name__)


@dataclass
class RtpOpusInput:
    """Extracts audio from RTP packets with OPUS."""

    opus_rate: int = 48000  # Hz
    opus_width: int = 2  # bytes
    opus_channels: int = 2
    opus_frame_size: int = 960  # samples per channel
    opus_payload_type: int = OPUS_PAYLOAD_TYPE  # set by GrandStream

    def __post_init__(
        self,
    ) -> None:
        """Initialize encoder and state."""
        self._decoder = opuslib.api.decoder.create_state(
            self.opus_rate, self.opus_channels
        )

    def process_packet(
        self,
        rtp_bytes: bytes,
        rate: int,
        width: int,
        channels: int,
    ) -> bytes:
        """Extract, decode, and return raw audio from RTP packet."""
        if channels not in (1, 2):
            raise ValueError("Only mono and stereo audio is supported")

        # Minimum header size
        if len(rtp_bytes) < 12:
            raise RtpError("RTP packet is too small")

        # See: https://en.wikipedia.org/wiki/Real-time_Transport_Protocol#Packet_header
        flags, payload_type, _sequence_num, _timestamp, _ssrc = struct.unpack(
            ">BBHLL", rtp_bytes[:12]
        )

        if flags >> 6 != 2:
            raise RtpError(f"Unsupported RTP version {flags >> 6}")

        payload_type &= 0x7F  # Remove marker bit
        if payload_type != self.opus_payload_type:
            raise RtpError(
                f"Expected payload type {self.opus_payload_type}, got {payload_type}"
            )

        # Skip the CSRC list and the header extension (RFC 3550, section 5.3.1)
        payload_start = 12 + 4 * (flags & 0x0F)
        if flags & 0x10:
            if len(rtp_bytes) < payload_start + 4:
                raise RtpError("RTP header extension is truncated")
            (extension_words,) = struct.unpack(
                ">H", rtp_bytes[payload_start + 2 : payload_start + 4]
            )
            payload_start += 4 + 4 * extension_words

        payload_end = len(rtp_bytes)
        if payload_end < payload_start:
            raise RtpError("RTP header is longer than the packet")

        if flags & 0x20:
            # The last byte counts the padding bytes, itself included
            padding = rtp_bytes[-1]
            if padding == 0 or padding > payload_end - payload_start:
                raise RtpError(f"Invalid RTP padding length {padding}")
            payload_end -= padding

        opus_bytes = rtp_bytes[payload_start:payload_end]

        # Decode into raw audio.
        # This will always be 48Khz stereo with 16-bit samples.
        audio_bytes = opuslib.api.decoder.decode(
            self._decoder,
            opus_bytes,
            len(opus_bytes),
            self.opus_frame_size,
            False,  # no forward error correction (fec)
        )

        # Convert to target sample rate, etc.
        if channels == 1:
            # Convert to mono
            audio_bytes = audioop.tomono(
                audio_bytes,
                self.opus_width,
                1.0,
                1.0,
            )

        if rate != self.opus_rate:
            # Resample
            audio_bytes, _state = audioop.ratecv(
                audio_bytes,
                self.opus_width,
                channels,
                self.opus_rate,
                rate,
                None,
            )

        if width != self.opus_width:
            # Resize
            audio_bytes = audioop.lin2lin(
                audio_bytes,
                self.opus_width,
                width,
            )

        return audio_bytes


@dataclass
class RtpOpusOutput:
    """Prepares audio to send to an RTP client using OPUS."""

    opus_rate: int = 48000  # Hz
    opus_width: int = 2  # bytes
    opus_channels: int = 2
    opus_frame_size: int = 960  # samples per channel
    opus_payload_type: int = OPUS_PAYLOAD_TYPE  # set by GrandStream
    opus_bytes_per_frame: int = 960 * 2 * 2  # 16-bit x stereo

    _rtp_flags: int = 0b10000000  # v2, no padding/extensions/CSRCs
    _rtp_sequence_num: int = 0
    _rtp_timestamp: int = 0
    _rtp_ssrc: int = 0

    _encoder: opuslib.Encoder = None
    _audio_buffer: bytes = None  # type: ignore[assignment]
    _resample_state: Any = None

    def __post_init__(
        self,
    ) -> None:
        """Initialize encoder and state."""
        self.set_channels(self.opus_channels)

        # Recommended to start from random offsets to aid encryption (RFC 3550)
        self._rtp_sequence_num = random.randint(0, 2**10)
        self._rtp_timestamp = random.randint(1, 2**10)
        self._rtp_ssrc = random.randint(0, 2**32 - 1)

    def set_channels(self, channels: int) -> None:
        """Create the encoder for a channel count, keeping the RTP stream state."""
        if channels not in (1, 2):
            raise ValueError("Only mono and stereo audio is supported")

        self.opus_channels = channels
        self.opus_bytes_per_frame = (
            self.opus_frame_size * self.opus_width * self.opus_channels
        )

        # Set up OPUS encoder for VoIP
        self._encoder = opuslib.Encoder(
            self.opus_rate,
            self.opus_channels,
            opuslib.APPLICATION_VOIP,
        )

        # Buffered audio has the layout of the previous channel count
        self.reset()

    def reset(self):
        """Clear audio buffer and state."""
        self._audio_buffer = b""
        self._resample_state = None

    def silence_frame(self) -> bytes:
        """Create RTP packet for silence frame."""
        audio_chunk = bytes(self.opus_bytes_per_frame)
        # Encode to OPUS packet
        opus_bytes = self._encoder.encode(audio_chunk, self.opus_frame_size)
        # Add RTP header
        # See: https://en.wikipedia.org/wiki/Real-time_Transport_Protocol#Packet_header
        rtp_bytes = struct.pack(
            ">BBHLL",
            self._rtp_flags,
            self.opus_payload_type,
            self._rtp_sequence_num,
            self._rtp_timestamp,
            self._rtp_ssrc,
        )
        # Next frame
        self._rtp_sequence_num = (self._rtp_sequence_num + 1) & 0xFFFF
        self._rtp_timestamp = (self._rtp_timestamp + self.opus_frame_size) & 0xFFFFFFFF

        # RTP packet
        return rtp_bytes + opus_bytes

    def process_audio(
        self,
        audio_bytes: bytes,
        rate: int,
        width: int,
        channels: int,
        is_end: bool = False,
    ) -> Iterable[bytes]:
        """Process a chunk of raw audio and yield RTP packet(s)."""
        if rate != self.opus_rate:
            # Convert to 48Khz
            audio_bytes, self._resample_state = audioop.ratecv(
                audio_bytes,
                width,
                channels,
                rate,
                self.opus_rate,
                self._resample_state,
            )

        if width != self.opus_width:
            # Adjust sample width
            audio_bytes = audioop.lin2lin(
                audio_bytes,
                width,
                self.opus_width,
            )

        if channels != self.opus_channels:
            if self.opus_channels == 2:
                # Convert to stereo
                audio_bytes = audioop.tostereo(
                    audio_bytes,
                    self.opus_width,
                    1.0,
                    1.0,
                )
            else:
                # Convert to mono
                audio_bytes = audioop.tomono(
                    audio_bytes,
                    self.opus_width,
                    0.5,
                    0.5,
                )

        self._audio_buffer += audio_bytes
        if is_end:
            # Pad with silence
            bytes_missing = -len(self._audio_buffer) % self.opus_bytes_per_frame
            if bytes_missing > 0:
                self._audio_buffer += bytes(bytes_missing)

        num_frames = len(self._audio_buffer) // self.opus_bytes_per_frame

        # Process chunks with *exactly* the desired number of frames
        for i in range(num_frames):
            offset = i * self.opus_bytes_per_frame
            audio_chunk = self._audio_buffer[
                offset : offset + self.opus_bytes_per_frame
            ]

            # Encode to OPUS packet
            opus_bytes = self._encoder.encode(audio_chunk, self.opus_frame_size)

            # Add RTP header
            # See: https://en.wikipedia.org/wiki/Real-time_Transport_Protocol#Packet_header
            rtp_bytes = struct.pack(
                ">BBHLL",
                self._rtp_flags,
                self.opus_payload_type,
                self._rtp_sequence_num,
                self._rtp_timestamp,
                self._rtp_ssrc,
            )

            # RTP packet
            yield rtp_bytes + opus_bytes

            # Next frame
            self._rtp_sequence_num = (self._rtp_sequence_num + 1) & 0xFFFF
            self._rtp_timestamp = (
                self._rtp_timestamp + self.opus_frame_size
            ) & 0xFFFFFFFF

        if num_frames > 0:
            # Remove audio already sent
            self._audio_buffer = self._audio_buffer[
                num_frames * self.opus_bytes_per_frame :
            ]

        if is_end:
            # Clear audio buffer and state
            self.reset()
