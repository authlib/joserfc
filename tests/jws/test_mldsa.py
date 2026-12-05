from copy import deepcopy
from unittest import TestCase

from joserfc import jws, jwt
from joserfc.errors import BadSignatureError, JoseError, KeyParameterError, UnsupportedAlgorithmError
from joserfc.jwk import AKPKey, KeySet, OKPKey
from joserfc.util import json_b64encode, urlsafe_b64decode, urlsafe_b64encode
from tests.base import read_fixture

ALGORITHMS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
SIGNATURE_SIZES = (2420, 3309, 4627)


class TestMLDSA(TestCase):
    def test_published_rfc_signatures(self):
        fixture = read_fixture("jws_rfc9964.json")
        for vector in fixture["tests"]:
            with self.subTest(algorithm=vector["jwk"]["alg"]):
                public_jwk = {name: value for name, value in vector["jwk"].items() if name != "priv"}
                key = AKPKey.import_key(public_jwk)
                result = jws.deserialize_compact(vector["jws"], key, algorithms=[key.algorithm])
                self.assertEqual(result.payload, fixture["payload"].encode("utf-8"))
                self.assertEqual(result.protected, {"alg": key.algorithm, "kid": vector["thumbprint"]})
                protected, payload, encoded_signature = vector["jws"].split(".")
                signature = bytearray(urlsafe_b64decode(encoded_signature.encode()))
                signature[0] ^= 1
                changed = ".".join((protected, payload, urlsafe_b64encode(signature).decode()))
                self.assertRaises(BadSignatureError, jws.deserialize_compact, changed, key, algorithms=[key.algorithm])

    def test_compact_payloads_and_direct_key_dispatch(self):
        for algorithm, signature_size in zip(ALGORITHMS, SIGNATURE_SIZES, strict=True):
            key = AKPKey.generate_key(algorithm)
            public = AKPKey.import_key(key.as_dict())
            for payload in (b"", "Unicode: தமிழ் ✓".encode(), bytes(range(256))):
                with self.subTest(algorithm=algorithm, payload_size=len(payload)):
                    token = jws.serialize_compact({"alg": algorithm}, payload, key, algorithms=[algorithm])
                    self.assertEqual(len(urlsafe_b64decode(token.split(".")[2].encode())), signature_size)
                    self.assertEqual(jws.deserialize_compact(token, public, algorithms=[algorithm]).payload, payload)

    def test_jwt_and_keyset_dispatch(self):
        keys = [AKPKey.generate_key(alg, auto_kid=True) for alg in ALGORITHMS]
        public = KeySet.import_key_set({"keys": [key.as_dict() for key in keys]})
        claims = {"sub": "alice", "iss": "urn:issuer", "aud": "urn:api"}
        for key in keys:
            with self.subTest(algorithm=key.algorithm):
                token = jwt.encode({"alg": key.algorithm, "kid": key.kid}, claims, key, algorithms=ALGORITHMS)
                result = jwt.decode(token, public, algorithms=ALGORITHMS)
                self.assertEqual(result.claims, claims)
                self.assertEqual(jwt.decode(token, lambda _: public, algorithms=ALGORITHMS).claims, claims)

    def test_flattened_and_general_json(self):
        keys = [AKPKey.generate_key(alg, auto_kid=True) for alg in ALGORITHMS]
        private = KeySet(keys)
        public = KeySet.import_key_set({"keys": [key.as_dict() for key in keys]})
        members = [{"protected": {"alg": key.algorithm, "kid": key.kid}} for key in keys]
        for key, member in zip(keys, members, strict=True):
            with self.subTest(algorithm=key.algorithm, serialization="flattened"):
                value = jws.serialize_json(member, b"JSON payload", key, algorithms=ALGORITHMS)
                self.assertEqual(jws.deserialize_json(value, public, algorithms=ALGORITHMS).payload, b"JSON payload")
        general = jws.serialize_json(members, b"JSON payload", private, algorithms=ALGORITHMS)
        self.assertEqual(len(general["signatures"]), 3)
        self.assertEqual(jws.deserialize_json(general, public, algorithms=ALGORITHMS).payload, b"JSON payload")
        # joserfc's general JSON verifier requires every listed signature to verify.
        for index in range(3):
            with self.subTest(changed_signature=index):
                changed = deepcopy(general)
                signature = bytearray(urlsafe_b64decode(changed["signatures"][index]["signature"].encode()))
                signature[0] ^= 1
                changed["signatures"][index]["signature"] = urlsafe_b64encode(signature).decode()
                self.assertRaises(BadSignatureError, jws.deserialize_json, changed, public, algorithms=ALGORITHMS)

    def test_detached_encoded_and_unencoded_binary_payloads(self):
        payload = b"external\x00\xff.\r\n"
        for algorithm in ALGORITHMS:
            with self.subTest(algorithm=algorithm):
                key = AKPKey.generate_key(algorithm)
                public = AKPKey.import_key(key.as_dict())
                token = jws.serialize_compact({"alg": algorithm}, payload, key, algorithms=[algorithm])
                detached = jws.detach_content(token)
                result = jws.deserialize_compact(detached, public, payload=payload, algorithms=[algorithm])
                self.assertEqual(result.payload, payload)
                self.assertRaises(
                    BadSignatureError,
                    jws.deserialize_compact,
                    detached,
                    public,
                    payload=b"changed",
                    algorithms=[algorithm],
                )
                # RFC 7797 uses the original binary payload in the signing input.
                protected = json_b64encode({"alg": algorithm, "b64": False, "crit": ["b64"]})
                signature = key.private_key.sign(protected + b"." + payload, context=b"")
                unencoded = (protected + b".." + urlsafe_b64encode(signature)).decode()
                result = jws.deserialize_compact(unencoded, public, payload=payload, algorithms=[algorithm])
                self.assertEqual(result.payload, payload)

    def test_pure_mldsa_empty_context(self):
        for algorithm in ALGORITHMS:
            with self.subTest(algorithm=algorithm):
                key = AKPKey.generate_key(algorithm)
                token = jws.serialize_compact({"alg": algorithm}, b"message", key, algorithms=[algorithm])
                protected, payload, signature = token.encode().split(b".")
                signing_input = protected + b"." + payload
                # Check JWS output against the public pure-ML-DSA backend operation.
                key.public_key.verify(urlsafe_b64decode(signature), signing_input, context=b"")
                contextual = key.private_key.sign(signing_input, context=b"a different protocol")
                changed = b".".join((protected, payload, urlsafe_b64encode(contextual))).decode()
                self.assertRaises(BadSignatureError, jws.deserialize_compact, changed, key, algorithms=[algorithm])

    def test_tampering_wrong_key_and_invalid_signature_lengths(self):
        for algorithm in ALGORITHMS:
            with self.subTest(algorithm=algorithm):
                key = AKPKey.generate_key(algorithm)
                token = jws.serialize_compact({"alg": algorithm}, b"original", key, algorithms=[algorithm])
                protected, payload, encoded_signature = token.split(".")
                signature = urlsafe_b64decode(encoded_signature.encode())
                values = [
                    ".".join((protected, urlsafe_b64encode(b"changed").decode(), encoded_signature)),
                    ".".join((protected, payload, urlsafe_b64encode(signature[:-1]).decode())),
                    ".".join((protected, payload, urlsafe_b64encode(signature + b"\0").decode())),
                ]
                for changed in values:
                    self.assertRaises(JoseError, jws.deserialize_compact, changed, key, algorithms=[algorithm])
                wrong = AKPKey.generate_key(algorithm, private=False)
                self.assertRaises(BadSignatureError, jws.deserialize_compact, token, wrong, algorithms=[algorithm])

    def test_explicit_algorithm_policy_and_key_binding(self):
        classical = OKPKey.generate_key("Ed25519")
        for algorithm in ALGORITHMS:
            with self.subTest(algorithm=algorithm):
                key = AKPKey.generate_key(algorithm)
                self.assertRaises(UnsupportedAlgorithmError, jws.serialize_compact, {"alg": algorithm}, b"message", key)
                self.assertRaises(
                    KeyParameterError,
                    jws.serialize_compact,
                    {"alg": algorithm},
                    b"message",
                    classical,
                    algorithms=[algorithm],
                )
                other_algorithm = "ML-DSA-65" if algorithm == "ML-DSA-44" else "ML-DSA-44"
                other = AKPKey.generate_key(other_algorithm)
                self.assertRaises(
                    KeyParameterError,
                    jws.serialize_compact,
                    {"alg": algorithm},
                    b"message",
                    other,
                    algorithms=[algorithm],
                )
                token = jws.serialize_compact({"alg": algorithm}, b"message", key, algorithms=[algorithm])
                registry = jws.JWSRegistry(algorithms=[other_algorithm])
                # Let the signature reach the algorithm policy check for every parameter set.
                registry.max_signature_length = 6170
                self.assertRaises(UnsupportedAlgorithmError, jws.deserialize_compact, token, key, registry=registry)

    def test_public_key_and_operation_policy(self):
        algorithm = "ML-DSA-65"
        key = AKPKey.generate_key(algorithm)
        public = AKPKey.import_key(key.as_dict())
        self.assertRaises(
            KeyParameterError, jws.serialize_compact, {"alg": algorithm}, b"message", public, algorithms=[algorithm]
        )
        token = jws.serialize_compact({"alg": algorithm}, b"message", key, algorithms=[algorithm])
        for metadata, operation in (
            ({"use": "enc"}, "sign"),
            ({"use": "enc"}, "verify"),
            ({"key_ops": ["verify"]}, "sign"),
            ({"key_ops": ["sign"]}, "verify"),
            ({"key_ops": []}, "sign"),
        ):
            with self.subTest(metadata=metadata, operation=operation):
                restricted = AKPKey.import_key(key.as_dict(private=True), parameters=metadata)
                if operation == "sign":
                    self.assertRaises(
                        KeyParameterError,
                        jws.serialize_compact,
                        {"alg": algorithm},
                        b"message",
                        restricted,
                        algorithms=[algorithm],
                    )
                else:
                    self.assertRaises(
                        KeyParameterError, jws.deserialize_compact, token, restricted, algorithms=[algorithm]
                    )
