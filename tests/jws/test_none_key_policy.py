from unittest import TestCase
from unittest.mock import Mock

from joserfc import jws, jwt
from joserfc.errors import BadSignatureError, InvalidKeyTypeError, UnsupportedAlgorithmError
from joserfc.jwk import AKPKey, ECKey, KeySet, OctKey, OKPKey, RSAKey
from joserfc.util import json_b64encode, urlsafe_b64encode


class TestNoneKeyPolicy(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.akp_keys = [AKPKey.generate_key(alg) for alg in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")]
        cls.keys = [
            *cls.akp_keys,
            RSAKey.generate_key(2048, parameters={"alg": "RS256"}),
            ECKey.generate_key("P-256", parameters={"alg": "ES256"}),
            OKPKey.generate_key("Ed25519", parameters={"alg": "Ed25519"}),
            OctKey.generate_key(256, parameters={"alg": "HS256"}),
        ]

    def test_supplied_keys_cannot_accept_unsigned_compact_jws(self):
        token = jws.serialize_compact({"alg": "none"}, b"payload", None, algorithms=["none"])
        for private_key in self.keys:
            public_key = type(private_key).import_key(private_key.as_dict())
            for key in (private_key, public_key):
                with self.subTest(algorithm=key.alg, private=key.is_private):
                    self.assertRaises(
                        InvalidKeyTypeError, jws.deserialize_compact, token, key, algorithms=[key.alg, "none"]
                    )
                    self.assertRaises(
                        InvalidKeyTypeError,
                        jws.serialize_compact,
                        {"alg": "none"},
                        b"payload",
                        key,
                        algorithms=[key.alg, "none"],
                    )

    def test_supplied_key_sources_are_not_ignored(self):
        token = jws.serialize_compact({"alg": "none"}, b"payload", None, algorithms=["none"])
        callback = Mock(return_value=self.akp_keys[0])
        for key in (KeySet([self.akp_keys[0]]), KeySet([]), callback):
            with self.subTest(key_source=type(key).__name__):
                self.assertRaises(InvalidKeyTypeError, jws.deserialize_compact, token, key, algorithms=["none"])
                self.assertRaises(
                    InvalidKeyTypeError, jws.serialize_compact, {"alg": "none"}, b"payload", key, algorithms=["none"]
                )
        callback.assert_not_called()

    def test_direct_validation_checks_the_key(self):
        token = jws.serialize_compact({"alg": "none"}, b"payload", None, algorithms=["none"])
        obj = jws.extract_compact(token.encode())
        registry = jws.JWSRegistry(algorithms=["ML-DSA-44", "none"])
        self.assertRaises(InvalidKeyTypeError, jws.validate_compact, obj, self.akp_keys[0], registry=registry)
        self.assertTrue(jws.validate_compact(obj, None, registry=registry))

    def test_unsigned_jwt_does_not_satisfy_an_akp_key(self):
        token = jws.serialize_compact({"alg": "none"}, b'{"sub":"alice"}', None, algorithms=["none"])
        for key in self.akp_keys:
            with self.subTest(algorithm=key.alg):
                self.assertRaises(InvalidKeyTypeError, jwt.decode, token, key, algorithms=[key.alg, "none"])
                self.assertRaises(
                    InvalidKeyTypeError,
                    jwt.encode,
                    {"alg": "none"},
                    {"sub": "alice"},
                    key,
                    algorithms=[key.alg, "none"],
                )

    def test_detached_payloads_keep_the_same_key_policy(self):
        for unencoded in (False, True):
            with self.subTest(unencoded=unencoded):
                header = {"alg": "none"}
                if unencoded:
                    header.update({"b64": False, "crit": ["b64"]})
                token = jws.serialize_compact(header, b"external payload", None, algorithms=["none"])
                detached = jws.detach_content(token)
                self.assertRaises(
                    InvalidKeyTypeError,
                    jws.deserialize_compact,
                    detached,
                    self.akp_keys[0],
                    algorithms=["ML-DSA-44", "none"],
                    payload=b"external payload",
                )
                result = jws.deserialize_compact(detached, None, algorithms=["none"], payload=b"external payload")
                self.assertEqual(result.payload, b"external payload")

    def test_explicit_none_still_requires_opt_in_and_empty_signature(self):
        self.assertRaises(UnsupportedAlgorithmError, jws.serialize_compact, {"alg": "none"}, b"payload", None)
        token = jws.serialize_compact({"alg": "none"}, b"payload", None, algorithms=["none"])
        self.assertRaises(UnsupportedAlgorithmError, jws.deserialize_compact, token, None)
        result = jws.deserialize_compact(token, None, algorithms=["none"])
        self.assertEqual(result.payload, b"payload")
        self.assertRaises(BadSignatureError, jws.deserialize_compact, token + "YQ", None, algorithms=["none"])

    def test_json_serializations_already_reject_akp_keys_for_none(self):
        signature = {"protected": json_b64encode({"alg": "none"}).decode(), "signature": ""}
        payload = urlsafe_b64encode(b"payload").decode()
        values = ({"payload": payload, **signature}, {"payload": payload, "signatures": [signature]})
        for key in self.akp_keys:
            for value in values:
                with self.subTest(algorithm=key.alg, general="signatures" in value):
                    self.assertRaises(
                        InvalidKeyTypeError, jws.deserialize_json, value, key, algorithms=[key.alg, "none"]
                    )
