"""
Google Safe Browsing API v5 Protocol Buffer Codec.
Implements Google Safe Browsing v5 SearchUrlsResponse wire-format serialization & deserialization.
Zero external dependencies (pure Python Proto3 decoder & encoder).

Official Schema:
package google.security.safebrowsing.v5;

message SearchUrlsResponse {
  repeated ThreatUrl threats = 1;
  google.protobuf.Duration cache_duration = 2;
}

message ThreatUrl {
  string url = 1;
  repeated ThreatType threat_types = 2;
}

enum ThreatType {
  THREAT_TYPE_UNSPECIFIED = 0;
  MALWARE = 1;
  SOCIAL_ENGINEERING = 2;
  UNWANTED_SOFTWARE = 3;
  POTENTIALLY_HARMFUL_APPLICATION = 4;
}
"""

from typing import Tuple, List, Dict, Any, Union, Optional


THREAT_TYPE_INT_TO_NAME: Dict[int, str] = {
    0: "THREAT_TYPE_UNSPECIFIED",
    1: "MALWARE",
    2: "SOCIAL_ENGINEERING",
    3: "UNWANTED_SOFTWARE",
    4: "POTENTIALLY_HARMFUL_APPLICATION",
}

THREAT_TYPE_NAME_TO_INT: Dict[str, int] = {
    "THREAT_TYPE_UNSPECIFIED": 0,
    "MALWARE": 1,
    "SOCIAL_ENGINEERING": 2,
    "UNWANTED_SOFTWARE": 3,
    "POTENTIALLY_HARMFUL_APPLICATION": 4,
}


def encode_varint(value: int) -> bytes:
    """Encodes an integer into standard unsigned 64-bit protobuf varint format."""
    if value < 0:
        value &= 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value & 0x7F)
    return bytes(out)


def decode_varint(stream: bytes, offset: int = 0) -> Tuple[int, int]:
    """Decodes a single varint from byte stream starting at offset."""
    res = 0
    shift = 0
    while offset < len(stream):
        b = stream[offset]
        offset += 1
        res |= (b & 0x7F) << shift
        if not (b & 0x80):
            return res, offset
        shift += 7
        if shift > 64:
            raise ValueError("Varint overflow (greater than 64 bits)")
    raise ValueError("Truncated protobuf stream while reading varint")


def decode_threat_url(data: bytes) -> Dict[str, Any]:
    """Decodes a binary ThreatUrl protobuf message."""
    offset = 0
    url = ""
    threat_types: List[str] = []

    while offset < len(data):
        tag, offset = decode_varint(data, offset)
        field_num = tag >> 3
        wire_type = tag & 0x07

        if field_num == 1:  # url: string
            if wire_type != 2:
                raise ValueError(f"Invalid wire type {wire_type} for url field (expected 2)")
            length, offset = decode_varint(data, offset)
            if offset + length > len(data):
                raise ValueError("Truncated url field in ThreatUrl")
            url = data[offset : offset + length].decode("utf-8", errors="replace")
            offset += length

        elif field_num == 2:  # threat_types: repeated ThreatType
            if wire_type == 2:  # packed repeated enum
                length, offset = decode_varint(data, offset)
                end = offset + length
                if end > len(data):
                    raise ValueError("Truncated packed threat_types in ThreatUrl")
                while offset < end:
                    tt_int, offset = decode_varint(data, offset)
                    tt_name = THREAT_TYPE_INT_TO_NAME.get(tt_int, f"THREAT_TYPE_{tt_int}")
                    if tt_name not in threat_types and tt_name != "THREAT_TYPE_UNSPECIFIED":
                        threat_types.append(tt_name)
            elif wire_type == 0:  # unpacked repeated enum
                tt_int, offset = decode_varint(data, offset)
                tt_name = THREAT_TYPE_INT_TO_NAME.get(tt_int, f"THREAT_TYPE_{tt_int}")
                if tt_name not in threat_types and tt_name != "THREAT_TYPE_UNSPECIFIED":
                    threat_types.append(tt_name)
            else:
                raise ValueError(f"Invalid wire type {wire_type} for threat_types in ThreatUrl")

        else:
            # Skip unknown field for forward compatibility
            if wire_type == 0:
                _, offset = decode_varint(data, offset)
            elif wire_type == 1:
                offset += 8
            elif wire_type == 2:
                length, offset = decode_varint(data, offset)
                offset += length
            elif wire_type == 5:
                offset += 4
            else:
                raise ValueError(f"Unsupported wire type {wire_type} in ThreatUrl")

    return {
        "url": url,
        "threatTypes": threat_types,
    }


def decode_duration(data: bytes) -> str:
    """Decodes google.protobuf.Duration message into a duration string (e.g. '300s')."""
    offset = 0
    seconds = 0
    nanos = 0

    while offset < len(data):
        tag, offset = decode_varint(data, offset)
        field_num = tag >> 3
        wire_type = tag & 0x07

        if field_num == 1 and wire_type == 0:
            seconds, offset = decode_varint(data, offset)
        elif field_num == 2 and wire_type == 0:
            nanos, offset = decode_varint(data, offset)
        else:
            if wire_type == 0:
                _, offset = decode_varint(data, offset)
            elif wire_type == 1:
                offset += 8
            elif wire_type == 2:
                length, offset = decode_varint(data, offset)
                offset += length
            elif wire_type == 5:
                offset += 4

    if nanos > 0:
        frac = f"{nanos:09d}".rstrip("0")
        return f"{seconds}.{frac}s"
    return f"{seconds}s"


def decode_search_urls_response(data: bytes) -> Dict[str, Any]:
    """
    Decodes Google Safe Browsing v5 SearchUrlsResponse binary protobuf payload into
    canonical dictionary format:
    {
        "threats": [
            {"url": "...", "threatTypes": ["MALWARE", ...]}
        ],
        "cacheDuration": "300s"
    }
    """
    if not data:
        # Empty protobuf response means 0 threats, default cache duration
        return {"threats": [], "cacheDuration": "300s"}

    offset = 0
    threats: List[Dict[str, Any]] = []
    cache_duration = "300s"

    while offset < len(data):
        tag, offset = decode_varint(data, offset)
        field_num = tag >> 3
        wire_type = tag & 0x07

        if field_num == 1:  # threats: repeated ThreatUrl
            if wire_type != 2:
                raise ValueError(f"Invalid wire type {wire_type} for threats field (expected 2)")
            length, offset = decode_varint(data, offset)
            if offset + length > len(data):
                raise ValueError("Truncated threats field in SearchUrlsResponse")
            t_data = data[offset : offset + length]
            offset += length
            threats.append(decode_threat_url(t_data))

        elif field_num == 2:  # cache_duration: Duration
            if wire_type != 2:
                raise ValueError(f"Invalid wire type {wire_type} for cache_duration field (expected 2)")
            length, offset = decode_varint(data, offset)
            if offset + length > len(data):
                raise ValueError("Truncated cache_duration field in SearchUrlsResponse")
            d_data = data[offset : offset + length]
            offset += length
            cache_duration = decode_duration(d_data)

        else:
            if wire_type == 0:
                _, offset = decode_varint(data, offset)
            elif wire_type == 1:
                offset += 8
            elif wire_type == 2:
                length, offset = decode_varint(data, offset)
                offset += length
            elif wire_type == 5:
                offset += 4
            else:
                raise ValueError(f"Unsupported wire type {wire_type} in SearchUrlsResponse")

    return {
        "threats": threats,
        "cacheDuration": cache_duration,
    }


def encode_threat_url(url: str, threat_types: List[Union[str, int]]) -> bytes:
    """Encodes a ThreatUrl message into binary protobuf bytes."""
    body = bytearray()

    # Field 1: url (string)
    url_bytes = url.encode("utf-8")
    body.extend(encode_varint((1 << 3) | 2))
    body.extend(encode_varint(len(url_bytes)))
    body.extend(url_bytes)

    # Field 2: threat_types (packed repeated enum)
    tt_bytes = bytearray()
    for tt in threat_types:
        if isinstance(tt, str):
            val = THREAT_TYPE_NAME_TO_INT.get(tt.upper(), 0)
        else:
            val = int(tt)
        tt_bytes.extend(encode_varint(val))

    body.extend(encode_varint((2 << 3) | 2))
    body.extend(encode_varint(len(tt_bytes)))
    body.extend(tt_bytes)

    return bytes(body)


def encode_duration(seconds: int, nanos: int = 0) -> bytes:
    """Encodes Duration message into binary protobuf bytes."""
    body = bytearray()
    body.extend(encode_varint((1 << 3) | 0))
    body.extend(encode_varint(seconds))
    if nanos:
        body.extend(encode_varint((2 << 3) | 0))
        body.extend(encode_varint(nanos))
    return bytes(body)


def encode_search_urls_response(
    threats: Optional[List[Dict[str, Any]]] = None,
    cache_duration_sec: int = 300,
    nanos: int = 0,
) -> bytes:
    """
    Encodes a SearchUrlsResponse into genuine binary protobuf wire format.
    Used for deterministic test fixtures.
    """
    body = bytearray()

    # Field 1: threats
    for t in (threats or []):
        url = t.get("url", "")
        tt_list = t.get("threatTypes") or t.get("threat_types") or []
        t_bytes = encode_threat_url(url, tt_list)
        body.extend(encode_varint((1 << 3) | 2))
        body.extend(encode_varint(len(t_bytes)))
        body.extend(t_bytes)

    # Field 2: cache_duration
    d_bytes = encode_duration(cache_duration_sec, nanos)
    body.extend(encode_varint((2 << 3) | 2))
    body.extend(encode_varint(len(d_bytes)))
    body.extend(d_bytes)

    return bytes(body)
