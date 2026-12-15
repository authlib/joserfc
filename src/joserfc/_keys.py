import random
from collections.abc import Iterator
from typing import Any, ClassVar, Self, TypedDict, cast

from ._rfc7517.types import AnyKey, DictKey, KeyParameters
from ._rfc7518.ec_key import ECKey
from ._rfc7518.oct_key import OctKey
from ._rfc7518.rsa_key import RSAKey
from ._rfc8037.okp_key import OKPKey
from ._rfc9964.akp_key import AKPKey
from .errors import (
    InvalidKeyIdError,
    InvalidKeyTypeError,
    KeyParameterError,
    MissingKeyError,
    MissingKeyTypeError,
    UnsupportedKeyAlgorithmError,
)
from .util import to_bytes

__all__ = [
    "OctKey",
    "RSAKey",
    "ECKey",
    "OKPKey",
    "AKPKey",
    "Key",
    "KeySet",
    "JWKRegistry",
    "KeySetSerialization",
]

Key = OctKey | RSAKey | ECKey | OKPKey | AKPKey


class JWKRegistry:
    """A registry for JWK to record ``joserfc`` supported key types.
    Normally, you would use explicit key types like ``OctKey``, ``RSAKey``;
    This registry provides a way to dynamically import and generate keys.
    For instance:

    .. code-block:: python

        from joserfc.jwk import JWKRegistry

        # instead of choosing which key type to use yourself,
        # JWKRegistry can import it automatically
        data = {"kty": "oct", "k": "..."}
        key = JWKRegistry.import_key(data)
    """

    key_types: dict[str, type[Key]] = {
        OctKey.key_type: OctKey,
        RSAKey.key_type: RSAKey,
        ECKey.key_type: ECKey,
        OKPKey.key_type: OKPKey,
        AKPKey.key_type: AKPKey,
    }

    @classmethod
    def import_key(cls, data: AnyKey, key_type: str | None = None, parameters: KeyParameters | None = None) -> Key:
        """A class method for importing a key from bytes, string, and dict.
        When ``value`` is a dict, this method can tell the key type automatically,
        otherwise, developers SHOULD pass the ``key_type`` themselves.

        :param data: the key data in bytes, string, or dict.
        :param key_type: an optional key type in string.
        :param parameters: extra key parameters
        :return: OctKey, RSAKey, ECKey, OKPKey, or AKPKey
        """
        if isinstance(data, dict) and key_type is None:
            if "kty" in data:
                key_type = cast(str, data["kty"])
            else:
                raise MissingKeyTypeError("Missing key type")

        if not isinstance(key_type, str) or key_type not in cls.key_types:
            raise InvalidKeyTypeError(f"Invalid key type: '{key_type}'")

        if isinstance(data, str):
            data = to_bytes(data)

        key_cls = cls.key_types[key_type]
        return key_cls.import_key(data, parameters)

    @classmethod
    def generate_key(
        cls,
        key_type: str,
        crv_or_size: str | int | None = None,
        parameters: KeyParameters | None = None,
        private: bool = True,
        auto_kid: bool = False,
    ) -> Key:
        """A class method for generating key according to the given key type.
        When ``key_type`` is "oct" and "RSA", the second parameter SHOULD be
        a key size in bits. When ``key_type`` is "EC" and "OKP", the second
        parameter SHOULD be a "crv" string.

        .. code-block:: python

            JWKRegistry.generate_key("RSA", 2048)
            JWKRegistry.generate_key("EC", "P-256")
        """
        if not isinstance(key_type, str) or key_type not in cls.key_types:
            raise InvalidKeyTypeError(f"Invalid key type: '{key_type}'")

        key_cls = cls.key_types[key_type]
        return key_cls.generate_key(crv_or_size, parameters, private, auto_kid)  # type: ignore[arg-type]


class KeySetSerialization(TypedDict):
    keys: list[DictKey]


class KeySet:
    #: keys in the key set
    keys: list[Key]

    registry_cls: type[JWKRegistry] = JWKRegistry
    algorithm_keys: ClassVar[dict[str, list[str]]] = {}

    def __init__(self, keys: list[Key]):
        for key in keys:
            key.ensure_kid()
        self.keys = keys

    def __iter__(self) -> Iterator[Key]:
        return iter(self.keys)

    def __bool__(self) -> bool:
        return bool(self.keys)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, KeySet):
            return False
        return self.keys == other.keys

    def as_dict(self, private: bool = False, **params: Any) -> KeySetSerialization:
        keys: list[DictKey] = []

        for key in self.keys:
            # trigger key to generate kid via thumbprint
            key.ensure_kid()
            keys.append(key.as_dict(private=private, **params))
        return {"keys": keys}

    def get_by_kid(self, kid: str | None = None, parameters: KeyParameters | None = None) -> Key:
        if kid is None and len(self.keys) == 1:
            return self.keys[0]

        if kid is None:
            # without a kid, look for the only key that fits the algorithm
            algorithm = parameters.get("alg") if parameters else None
            key_types = self.algorithm_keys.get(algorithm) if algorithm else None
            keys = [k for k in self.keys if not key_types or k.key_type in key_types]
        else:
            keys = [key for key in self.keys if key.kid == kid]

        if parameters:
            keys = list(_filter_keys_by_parameters(keys, parameters))

        if keys and (kid is not None or len(keys) == 1):
            return keys[0]
        raise InvalidKeyIdError(f"No key for kid: '{kid}'")

    def pick_random_key(self, algorithm: str | None = None, parameters: KeyParameters | None = None) -> Key | None:
        key_types = self.algorithm_keys.get(algorithm) if algorithm else None
        if key_types:
            keys = [k for k in self.keys if k.key_type in key_types]
        else:
            keys = self.keys

        if parameters:
            keys = list(_filter_keys_by_parameters(keys, parameters))

        if keys:
            return random.choice(keys)
        return None

    @classmethod
    def import_key_set(
        cls,
        value: KeySetSerialization,
        parameters: KeyParameters | None = None,
        *,
        public_only: bool = False,
    ) -> Self:
        """Import a JWK Set, optionally requiring public key material only.

        :param public_only: reject private or symmetric keys in a public JWKS.
            Private members of recognized key types are rejected even when the
            algorithm is unsupported. Unknown key types are still ignored.
        """
        keys: list[Key] = []

        for data in value["keys"]:
            if public_only and isinstance(data, dict):
                key_type = data.get("kty")
                key_cls = cls.registry_cls.key_types.get(key_type) if isinstance(key_type, str) else None
                if key_cls is not None and any(
                    member.private and (name in data or (parameters is not None and name in parameters))
                    for name, member in key_cls.value_registry.items()
                ):
                    raise KeyParameterError("Private key material is not allowed in a public key set")

            # RFC 7517, Section 5: ignore a key whose "kty" is not understood
            # rather than failing the whole set (for example a post-quantum key
            # published alongside classical ones).
            try:
                key = cls.registry_cls.import_key(data, parameters=parameters)
            except InvalidKeyTypeError:
                continue
            except UnsupportedKeyAlgorithmError:
                # AKP is extensible: an unknown AKP algorithm must not prevent
                # importing other usable keys (RFC 7517, Section 5).
                if data.get("kty") != "AKP":
                    raise
                continue

            if public_only and key.is_private:
                raise KeyParameterError("Private key material is not allowed in a public key set")
            keys.append(key)

        if not keys:
            raise MissingKeyError("No keys to import")

        return cls(keys)

    @classmethod
    def generate_key_set(
        cls,
        key_type: str,
        crv_or_size: str | int,
        parameters: KeyParameters | None = None,
        private: bool = True,
        count: int = 4,
    ) -> Self:
        keys: list[Key] = []
        for _ in range(count):
            key = cls.registry_cls.generate_key(key_type, crv_or_size, parameters, private)
            keys.append(key)

        return cls(keys)


def _filter_keys_by_parameters(keys: list[Key], parameters: KeyParameters) -> Iterator[Key]:
    _use = parameters.get("use")
    _alg = parameters.get("alg")

    for key in keys:
        designed_use = key.get("use")
        if designed_use and _use and designed_use != _use:
            continue

        designed_alg = key.get("alg")
        if designed_alg and _alg and designed_alg != _alg:
            continue

        yield key
