from .._keys import Key
from ..errors import (
    DecodeError,
    MissingAlgorithmError,
    MissingEncryptionError,
)
from ..registry import decode_protected_header, decode_segment
from ..util import urlsafe_b64encode
from .models import CompactEncryption, Recipient
from .registry import JWERegistry

__all__ = [
    "represent_compact",
    "extract_compact",
]


def represent_compact(obj: CompactEncryption) -> bytes:
    assert obj.recipient is not None
    encrypted_key = obj.recipient.encrypted_key
    assert encrypted_key is not None
    return b".".join(
        [
            obj.base64_segments["aad"],
            urlsafe_b64encode(encrypted_key),
            obj.base64_segments["iv"],
            obj.base64_segments["ciphertext"],
            obj.base64_segments["tag"],
        ]
    )


def extract_compact(value: bytes, registry: JWERegistry) -> CompactEncryption:
    registry.validate_compact_value_size(value)

    parts = value.split(b".")
    if len(parts) != 5:
        raise DecodeError("Invalid JSON Web Encryption")

    header_segment, ek_segment, iv_segment, ciphertext_segment, tag_segment = parts
    registry.validate_protected_header_size(header_segment)
    registry.validate_encrypted_key_size(ek_segment)
    registry.validate_initialization_vector_size(iv_segment)
    registry.validate_ciphertext_size(ciphertext_segment)
    registry.validate_auth_tag_size(tag_segment)
    protected = decode_protected_header(header_segment)
    if "alg" not in protected:
        raise MissingAlgorithmError()
    if "enc" not in protected:
        raise MissingEncryptionError()

    obj = CompactEncryption(protected)
    obj.base64_segments.update(
        {
            "aad": header_segment,
            "iv": iv_segment,
            "ciphertext": ciphertext_segment,
            "tag": tag_segment,
        }
    )
    obj.bytes_segments.update(
        {
            "iv": decode_segment(iv_segment, "initialization vector"),
            "ciphertext": decode_segment(ciphertext_segment, "ciphertext"),
            "tag": decode_segment(tag_segment, "authentication tag"),
        }
    )
    recipient: Recipient[Key] = Recipient(obj)
    recipient.encrypted_key = decode_segment(ek_segment, "encrypted key")
    obj.recipient = recipient
    return obj
