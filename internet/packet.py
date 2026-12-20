import hashlib
import struct
from dataclasses import dataclass
from enum import IntEnum


MAGIC = b"QN"
PROTOCOL_VERSION = 1
HEADER_FORMAT = "!2sBB4s"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)  # 8 bytes


class PacketType(IntEnum):
    HANDSHAKE_SENDER = 1    
    HANDSHAKE_RECEIVER = 2  
    DATA = 3                
    ACK_OK = 4              



# generates a session ID from the shared key
def derive_session_id(shared_key: str) -> bytes:   
    """Derives a 4-byte logical session address from the shared key."""
    digest = hashlib.sha256(shared_key.strip().encode("utf-8")).digest()
    return digest[:4]


@dataclass(frozen=True)
class InternetPacket:
    packet_type: PacketType
    session_id: bytes
    payload: bytes
    version: int = PROTOCOL_VERSION


    # Converting packet into byte
    def to_bytes(self) -> bytes:
    
        if len(self.session_id) != 4:
            raise ValueError("session_id must be exactly 4 bytes.")

        header = struct.pack(
            HEADER_FORMAT,
            MAGIC,
            self.version,
            int(self.packet_type),
            self.session_id,
        )
        return header + self.payload

    @classmethod
    def from_bytes(
        cls,
        raw_packet: bytes,
        expected_session_id: bytes | None = None,
    ) -> "InternetPacket | None":
        """
        Decapsulates and validates an incoming packet.
        Returns None if magic/version/type is invalid or session_id does not match.
        """
        if len(raw_packet) < HEADER_SIZE:
            return None

        # Converts binary bytes back into their original field
        magic, version, raw_type, session_id = struct.unpack(
            HEADER_FORMAT, raw_packet[:HEADER_SIZE]
        )   

        if magic != MAGIC or version != PROTOCOL_VERSION:
            return None

        try:
            packet_type = PacketType(raw_type)
        except ValueError:
            return None

        if expected_session_id is not None and session_id != expected_session_id:
            return None

        return cls(
            packet_type=packet_type,
            session_id=session_id,
            payload=raw_packet[HEADER_SIZE:],
            version=version,
        )