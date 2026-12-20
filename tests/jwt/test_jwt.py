import sys
from unittest import TestCase, skipIf

from joserfc import jwe, jws, jwt
from joserfc.errors import (
    DecodeError,
    InvalidPayloadError,
    MissingClaimError,
    UnsupportedAlgorithmError,
    UnsupportedHeaderError,
)
from joserfc.jwk import GuestProtocol, Key, OctKey, import_key


def use_embedded_jwk(obj: GuestProtocol) -> Key:
    headers = obj.headers()
    return import_key(headers["jwk"])


class TestJWT(TestCase):
    oct_key = OctKey.generate_key()

    def test_default_type(self):
        data = jwt.encode({"alg": "HS256"}, {"sub": "a"}, self.oct_key)
        token = jwt.decode(data, self.oct_key)
        self.assertEqual(token.header["typ"], "JWT")

        data = jwt.encode({"alg": "HS256"}, {"sub": "a"}, self.oct_key, default_type=None)
        token = jwt.decode(data, self.oct_key)
        self.assertNotIn("typ", token.header)

        data = jwt.encode({"alg": "HS256"}, {"sub": "a"}, self.oct_key, default_type="jwt+at")
        token = jwt.decode(data, self.oct_key)
        self.assertEqual(token.header["typ"], "jwt+at")

    def test_invalid_payload(self):
        data = jws.serialize_compact({"alg": "HS256"}, b"hello", self.oct_key)
        self.assertRaises(InvalidPayloadError, jwt.decode, data, self.oct_key)

    def test_payload_must_be_a_json_object(self):
        for payload in (b"[1, 2, 3]", b"null", b'"claims"', b"1", b"true"):
            with self.subTest(payload=payload):
                data = jws.serialize_compact({"alg": "HS256"}, payload, self.oct_key)
                self.assertRaises(InvalidPayloadError, jwt.decode, data, self.oct_key)

    @skipIf(
        sys.version_info >= (3, 14),
        "CPython >= 3.14 uses a non-recursive JSON parser; "
        "deeply nested payloads parse without RecursionError",
    )
    def test_deeply_nested_payload_is_invalid(self):
        # on Python <= 3.13, a deeply nested payload raises RecursionError
        # from json.loads, which must surface as InvalidPayloadError,
        # not as a raw RecursionError
        payload = b'{"a":' + b"[" * 30000 + b"]" * 30000 + b"}"
        data = jws.serialize_compact({"alg": "HS256"}, payload, self.oct_key)
        self.assertRaises(InvalidPayloadError, jwt.decode, data, self.oct_key)

    def test_claims_registry(self):
        data = jwt.encode({"alg": "HS256"}, {"sub": "a"}, self.oct_key)
        token = jwt.decode(data, self.oct_key)

        claims_registry = jwt.JWTClaimsRegistry(iss={"essential": True})
        self.assertRaises(MissingClaimError, claims_registry.validate, token.claims)

        data = jwt.encode({"alg": "HS256"}, {"iss": "a"}, self.oct_key)
        obj = jwt.decode(data, self.oct_key)
        self.assertEqual(obj.claims["iss"], "a")

    def test_jwe_format(self):
        header = {"alg": "A128KW", "enc": "A128GCM"}
        claims = {"iss": "https://authlib.org"}
        key = OctKey.generate_key(128)
        registry = jwe.JWERegistry()
        result = jwt.encode(header, claims, key, registry=registry)
        self.assertEqual(result.count("."), 4)

        token = jwt.decode(result, key, registry=registry)
        self.assertEqual(token.claims, claims)

    def test_using_registry(self):
        key = OctKey.generate_key(128)
        value1 = jwt.encode({"alg": "HS256"}, {"sub": "a"}, key, registry=jws.JWSRegistry())
        jwt.decode(value1, key, registry=jws.JWSRegistry())
        value2 = jwt.encode({"alg": "A128KW", "enc": "A128GCM"}, {"sub": "a"}, key, registry=jwe.JWERegistry())
        jwt.decode(value2, key, registry=jwe.JWERegistry())

        self.assertRaises(
            KeyError,
            jwt.encode,
            {"alg": "HS256"},
            {"sub": "a"},
            key,
            registry=jwe.JWERegistry(),
        )
        self.assertRaises(
            UnsupportedHeaderError,
            jwt.encode,
            {"alg": "A128KW", "enc": "A128GCM"},
            {"sub": "a"},
            key,
            registry=jws.JWSRegistry(),
        )
        self.assertRaises(
            DecodeError,
            jwt.decode,
            value1,
            key,
            registry=jwe.JWERegistry(),
        )
        self.assertRaises(
            DecodeError,
            jwt.decode,
            value2,
            key,
            registry=jws.JWSRegistry(),
        )

    def test_algorithms_accepts_any_collection(self):
        # ``algorithms`` only needs to support ``in`` and truthiness, so any
        # collection works, not just a list.
        data = jwt.encode({"alg": "HS256"}, {"sub": "a"}, self.oct_key)
        for algorithms in (["HS256"], ("HS256",), {"HS256"}, frozenset({"HS256"})):
            token = jwt.decode(data, self.oct_key, algorithms=algorithms)
            self.assertEqual(token.claims["sub"], "a")

    def test_algorithms_collection_rejects_disallowed(self):
        data = jwt.encode({"alg": "HS256"}, {"sub": "a"}, self.oct_key)
        # a disallowed algorithm is still rejected when given as a non-list
        self.assertRaises(
            UnsupportedAlgorithmError,
            jwt.decode,
            data,
            self.oct_key,
            ("HS384",),
        )

    def test_with_embedded_jwk(self):
        value = (
            "eyJqd2siOnsiY3J2IjoiUC0yNTYiLCJ4IjoiVU05ZzVuS25aWFlvdldBbE"
            "03NmNMejl2VG96UmpfX0NIVV9kT2wtZ09vRSIsInkiOiJkczhhZVF3MWwy"
            "Y0RDQTdiQ2tPTnZ3REtwWEFidFhqdnFDbGVZSDhXc19VIiwia3R5IjoiRU"
            "MifSwiYWxnIjoiRVMyNTYifQ.eyJpc3MiOiJ1cm46ZXhhbXBsZTppc3N1Z"
            "XIiLCJhdWQiOiJ1cm46ZXhhbXBsZTphdWRpZW5jZSIsImlhdCI6MTYwNDU"
            "4MDc5NH0.60boak3_dErnW47ZPty1C0nrjeVq86EN_eK0GOq6K8w2OA0th"
            "KoBxFK4j-NuU9yZ_A9UKGxPT_G87DladBaV9g"
        )
        token = jwt.decode(value, use_embedded_jwk)
        self.assertEqual(token.claims["iss"], "urn:example:issuer")
