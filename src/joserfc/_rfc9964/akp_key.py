import base64
import binascii
import hmac
import re
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass
from typing import Any, Literal, Self, cast

from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA44PrivateKey,
    MLDSA44PublicKey,
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
    MLDSA87PrivateKey,
    MLDSA87PublicKey,
)

from .._rfc7517.models import AsymmetricKey
from .._rfc7517.pem import CryptographyBinding, import_from_pem_key
from .._rfc7517.types import AnyKey, DictKey, KeyParameters
from ..errors import InvalidKeyTypeError, KeyParameterError, UnsupportedKeyAlgorithmError
from ..registry import KeyParameter
from ..util import to_bytes, urlsafe_b64encode

LiteralAlgorithms = Literal["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
PrivateAKPKey = MLDSA44PrivateKey | MLDSA65PrivateKey | MLDSA87PrivateKey
PublicAKPKey = MLDSA44PublicKey | MLDSA65PublicKey | MLDSA87PublicKey
NativeAKPKey = PrivateAKPKey | PublicAKPKey


@dataclass(frozen=True)
class MLDSAParameterSet:
    name: LiteralAlgorithms
    private_class: type[PrivateAKPKey]
    public_class: type[PublicAKPKey]
    public_size: int
    signature_size: int


PARAMETER_SETS = {
    "ML-DSA-44": MLDSAParameterSet("ML-DSA-44", MLDSA44PrivateKey, MLDSA44PublicKey, 1312, 2420),
    "ML-DSA-65": MLDSAParameterSet("ML-DSA-65", MLDSA65PrivateKey, MLDSA65PublicKey, 1952, 3309),
    "ML-DSA-87": MLDSAParameterSet("ML-DSA-87", MLDSA87PrivateKey, MLDSA87PublicKey, 2592, 4627),
}
PRIVATE_KEY_TYPES = (MLDSA44PrivateKey, MLDSA65PrivateKey, MLDSA87PrivateKey)
NATIVE_KEY_TYPES = PRIVATE_KEY_TYPES + (MLDSA44PublicKey, MLDSA65PublicKey, MLDSA87PublicKey)
IDENTITY_MEMBERS = frozenset({"kty", "alg", "pub", "priv"})
BASE64URL_PATTERN = re.compile(r"[A-Za-z0-9_-]+", re.ASCII)


def get_parameter_set(algorithm: object) -> MLDSAParameterSet:
    if not isinstance(algorithm, str) or not algorithm:
        raise KeyParameterError("'alg' must be a nonempty string")
    if algorithm not in PARAMETER_SETS:
        raise UnsupportedKeyAlgorithmError(f"Unsupported AKP algorithm: '{algorithm}'")
    return PARAMETER_SETS[algorithm]


def get_key_parameter_set(key: NativeAKPKey) -> MLDSAParameterSet:
    for parameters in PARAMETER_SETS.values():
        if isinstance(key, (parameters.private_class, parameters.public_class)):
            return parameters
    raise InvalidKeyTypeError("Expected a cryptography ML-DSA key")


def decode_key_member(value: object, size: int, member: str) -> bytes:
    # Bound work before decoding, and reject noncanonical base64url encodings.
    if not isinstance(value, str) or len(value) != (size * 8 + 5) // 6 or BASE64URL_PATTERN.fullmatch(value) is None:
        raise KeyParameterError(f"'{member}' must encode exactly {size} bytes as unpadded base64url")
    try:
        decoded = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as error:
        raise KeyParameterError(f"Invalid base64url in '{member}'") from error
    if len(decoded) != size or urlsafe_b64encode(decoded).decode("ascii") != value:
        raise KeyParameterError(f"Noncanonical base64url in '{member}'")
    return decoded


def merge_parameters(data: DictKey, parameters: Mapping[str, Any] | None) -> DictKey:
    if parameters is not None:
        for name in IDENTITY_MEMBERS.intersection(parameters):
            if name not in data or parameters[name] != data[name]:
                raise KeyParameterError(f"Cannot override key identity member '{name}'")
        data.update(deepcopy(parameters))
    return data


class AKPBinding(CryptographyBinding):
    key_type = "AKP"
    _cryptography_key_types = NATIVE_KEY_TYPES

    @classmethod
    def import_from_dict(cls, value: DictKey) -> NativeAKPKey:
        if "priv" in value:
            return cls.import_private_key(value)
        return cls.import_public_key(value)

    @classmethod
    def import_private_key(cls, obj: DictKey) -> PrivateAKPKey:
        parameters = get_parameter_set(obj.get("alg"))
        public = decode_key_member(obj.get("pub"), parameters.public_size, "pub")
        seed = decode_key_member(obj.get("priv"), 32, "priv")
        key = parameters.private_class.from_seed_bytes(seed)
        if not hmac.compare_digest(key.public_key().public_bytes_raw(), public):
            raise KeyParameterError("'pub' does not match the key derived from 'priv'")
        return key

    @classmethod
    def import_public_key(cls, obj: DictKey) -> PublicAKPKey:
        parameters = get_parameter_set(obj.get("alg"))
        public = decode_key_member(obj.get("pub"), parameters.public_size, "pub")
        return parameters.public_class.from_public_bytes(public)

    @classmethod
    def export_private_key(cls, key: PrivateAKPKey) -> DictKey:
        result = cls.export_public_key(key.public_key())
        try:
            seed = key.private_bytes_raw()
        except ValueError as error:
            raise KeyParameterError("RFC 9964 requires a seed-backed private key") from error
        if len(seed) != 32:
            raise KeyParameterError("RFC 9964 private keys require a 32-byte seed")
        result["priv"] = urlsafe_b64encode(seed).decode("ascii")
        return result

    @classmethod
    def export_public_key(cls, key: PublicAKPKey) -> DictKey:
        parameters = get_key_parameter_set(key)
        return {
            "alg": parameters.name,
            "pub": urlsafe_b64encode(key.public_bytes_raw()).decode("ascii"),
        }

    @classmethod
    def import_from_bytes(cls, value: bytes, password: str | bytes | None = None) -> NativeAKPKey:
        key = import_from_pem_key(value, to_bytes(password) if password is not None else None)
        if not cls.check_cryptography_key(key):
            raise InvalidKeyTypeError("Not an ML-DSA key")
        return cast(NativeAKPKey, key)


class AKPKey(AsymmetricKey[PrivateAKPKey, PublicAKPKey]):
    """Algorithm Key Pair for ML-DSA, as defined by RFC 9964.

    The required ``alg`` is bound to the native key's parameter set. Private
    JWKs contain a 32-byte seed in ``priv``; expanded-only keys are unsupported.
    """

    key_type = "AKP"
    value_registry = {
        "alg": KeyParameter("Algorithm", "str", private=False, required=True),
        "pub": KeyParameter("Public key", "str", private=False, required=True),
        "priv": KeyParameter("Private seed", "str", private=True, required=False),
    }
    binding = AKPBinding

    def __init__(
        self,
        raw_value: NativeAKPKey,
        original_value: Any = None,
        parameters: KeyParameters | None = None,
    ):
        get_key_parameter_set(raw_value)
        canonical = self.binding.convert_raw_key_to_dict(raw_value, isinstance(raw_value, PRIVATE_KEY_TYPES))
        canonical["kty"] = self.key_type
        data = deepcopy(original_value) if isinstance(original_value, dict) else canonical
        if isinstance(original_value, dict):
            self.validate_dict_key(data)
            for name in IDENTITY_MEMBERS:
                if data.get(name) != canonical.get(name):
                    raise KeyParameterError(f"'{name}' does not match the native key")
        super().__init__(raw_value, merge_parameters(data, parameters))

    @classmethod
    def validate_dict_key(cls, data: DictKey) -> None:
        if data.get("kty") != cls.key_type:
            raise KeyParameterError("'kty' must be 'AKP'")
        parameters = get_parameter_set(data.get("alg"))
        decode_key_member(data.get("pub"), parameters.public_size, "pub")
        if "priv" in data:
            decode_key_member(data["priv"], 32, "priv")
        if "use" in data and not isinstance(data["use"], str):
            raise KeyParameterError("'use' must be a string")
        if "key_ops" in data:
            operations = data["key_ops"]
            if (
                not isinstance(operations, list)
                or any(not isinstance(op, str) for op in operations)
                or len(operations) != len(set(operations))
            ):
                raise KeyParameterError("'key_ops' must be a list of distinct strings")
        try:
            super().validate_dict_key(data)
        except (TypeError, ValueError, KeyError) as error:
            raise KeyParameterError("Invalid JWK metadata") from error

    @property
    def dict_value(self) -> DictKey:
        # Do not expose mutable identity or key-operation metadata to callers.
        return deepcopy(self._dict_value)

    @property
    def is_private(self) -> bool:
        return isinstance(self.raw_value, PRIVATE_KEY_TYPES)

    @property
    def public_key(self) -> PublicAKPKey:
        if isinstance(self.raw_value, PRIVATE_KEY_TYPES):
            return self.raw_value.public_key()
        return self.raw_value

    @property
    def private_key(self) -> PrivateAKPKey | None:
        if isinstance(self.raw_value, PRIVATE_KEY_TYPES):
            return self.raw_value
        return None

    @property
    def algorithm(self) -> LiteralAlgorithms:
        return get_key_parameter_set(self.raw_value).name

    @classmethod
    def import_key(
        cls,
        value: AnyKey | NativeAKPKey,
        parameters: KeyParameters | None = None,
        password: str | bytes | None = None,
    ) -> Self:
        if isinstance(value, NATIVE_KEY_TYPES):
            if password is not None:
                raise KeyParameterError("A password is only valid for a serialized private key")
            return cls(value, parameters=parameters)
        if isinstance(value, dict) and password is not None:
            raise KeyParameterError("A JWK does not accept a password")
        return super().import_key(value, parameters, password)

    @classmethod
    def generate_key(
        cls,
        algorithm: LiteralAlgorithms | None = "ML-DSA-65",
        parameters: KeyParameters | None = None,
        private: bool = True,
        auto_kid: bool = False,
    ) -> Self:
        """Generate an ML-DSA key, defaulting to the ML-DSA-65 parameter set."""
        parameter_set = get_parameter_set("ML-DSA-65" if algorithm is None else algorithm)
        raw_key = parameter_set.private_class.generate()
        key = cls(raw_key if private else raw_key.public_key(), parameters=parameters)
        if auto_kid:
            key.ensure_kid()
        return key

    def as_dict(self, private: bool = False, **params: Any) -> DictKey:
        data = super().as_dict(private=private)
        merge_parameters(data, params)
        self.validate_dict_key(data)
        return data

    def as_bytes(
        self,
        encoding: Literal["PEM", "DER"] | None = None,
        private: bool = False,
        password: str | None = None,
    ) -> bytes:
        if private and not self.is_private:
            raise ValueError("This key is not a private key.")
        if password is not None and not private:
            raise ValueError("A password is only valid for private-key export")
        return super().as_bytes(encoding, private, password)
