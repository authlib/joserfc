import hmac
from unittest import TestCase
from unittest.mock import patch

from joserfc import jws, jwt
from joserfc._rfc7515.model import JWSAlgModel
from joserfc.errors import ExceededSizeError, UnsupportedAlgorithmError
from joserfc.jwk import OctKey
from joserfc.jws import JWSRegistry


class LargeSignatureAlgorithm(JWSAlgModel):
    """Test the parser's size policy independently of any native backend."""

    def __init__(self, name, signature_size):
        self.name = name
        self.signature_size = signature_size
        self.padding = b"\x00" * (signature_size - 32)

    def sign(self, msg, key):
        return hmac.digest(key.get_op_key("sign"), msg, "sha256") + self.padding

    def verify(self, msg, sig, key):
        expected = hmac.digest(key.get_op_key("verify"), msg, "sha256") + self.padding
        return hmac.compare_digest(sig, expected)


class RegistrySignatureSizesTest(TestCase):
    key = OctKey.import_key(b"a" * 32)
    sizes = {
        "TEST-LARGE-44": (2420, 3227),
        "TEST-LARGE-65": (3309, 4412),
        "TEST-LARGE-87": (4627, 6170),
    }

    def setUp(self):
        algorithms = {name: LargeSignatureAlgorithm(name, size[0]) for name, size in self.sizes.items()}
        patcher = patch.dict(JWSRegistry.algorithms, algorithms)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_default_and_classical_limits_unchanged(self):
        for algorithms in (None, [], ["HS256"], ["unknown"]):
            with self.subTest(algorithms=algorithms):
                self.assertEqual(JWSRegistry(algorithms=algorithms).max_signature_length, 1024)
        self.assertEqual(JWSRegistry.max_signature_length, 1024)
        self.assertEqual(jws.default_registry.max_signature_length, 1024)

    def test_explicit_algorithms_set_finite_encoded_limits(self):
        for name, (_, encoded_size) in self.sizes.items():
            with self.subTest(algorithm=name):
                registry = JWSRegistry(algorithms=[name])
                self.assertEqual(registry.max_signature_length, encoded_size)
                registry.validate_signature_size(b"a" * encoded_size)
                self.assertRaises(ExceededSizeError, registry.validate_signature_size, b"a" * (encoded_size + 1))
        mixed = JWSRegistry(algorithms=["HS256", "unknown", "TEST-LARGE-44", "TEST-LARGE-87"])
        self.assertEqual(mixed.max_signature_length, 6170)

    def test_algorithm_policy_unchanged(self):
        recommended = JWSRegistry.recommended[:]
        registry = JWSRegistry(algorithms=["TEST-LARGE-65"])
        self.assertEqual(registry.get_alg("TEST-LARGE-65").name, "TEST-LARGE-65")
        self.assertRaises(UnsupportedAlgorithmError, registry.get_alg, "HS256")
        self.assertRaises(UnsupportedAlgorithmError, JWSRegistry().get_alg, "TEST-LARGE-65")
        self.assertEqual(JWSRegistry.recommended, recommended)

    def test_inherited_default_limit_can_expand(self):
        class InheritedRegistry(JWSRegistry):
            pass

        self.assertEqual(InheritedRegistry(algorithms=["TEST-LARGE-87"]).max_signature_length, 6170)

    def test_explicit_subclass_limits_are_respected(self):
        for cap in (256, 1024, 8192):
            with self.subTest(cap=cap):

                class CappedRegistry(JWSRegistry):
                    max_signature_length = cap

                class InheritedCapRegistry(CappedRegistry):
                    pass

                for registry_type in (CappedRegistry, InheritedCapRegistry):
                    registry = registry_type(algorithms=["TEST-LARGE-87"])
                    self.assertEqual(registry.max_signature_length, cap)

    def test_preset_instance_limit_is_respected(self):
        class CappedRegistry(JWSRegistry):
            def __init__(self, cap):
                self.max_signature_length = cap
                super().__init__(algorithms=["TEST-LARGE-87"])

        for cap in (256, 1024, 8192):
            with self.subTest(cap=cap):
                self.assertEqual(CappedRegistry(cap).max_signature_length, cap)

    def test_global_limit_overrides_are_respected(self):
        for cap in (256, 8192):
            with self.subTest(cap=cap), patch.object(JWSRegistry, "max_signature_length", cap):
                self.assertEqual(JWSRegistry(algorithms=["TEST-LARGE-87"]).max_signature_length, cap)

    def test_compact_algorithms_argument_configures_extraction(self):
        for name in self.sizes:
            with self.subTest(algorithm=name):
                value = jws.serialize_compact({"alg": name}, b"payload", self.key, algorithms=[name])
                decoded = jws.deserialize_compact(value, self.key, algorithms=[name])
                self.assertEqual(decoded.payload, b"payload")

    def test_jwt_algorithms_argument_configures_extraction(self):
        name = "TEST-LARGE-65"
        token = jwt.encode({"alg": name}, {"sub": "alice"}, self.key, algorithms=[name])
        decoded = jwt.decode(token, self.key, algorithms=[name])
        self.assertEqual(decoded.claims, {"sub": "alice"})

    def test_json_algorithms_argument_configures_extraction(self):
        name = "TEST-LARGE-65"
        for members in ({"protected": {"alg": name}}, [{"protected": {"alg": name}}]):
            with self.subTest(members=members):
                value = jws.serialize_json(members, b"payload", self.key, algorithms=[name])
                decoded = jws.deserialize_json(value, self.key, algorithms=[name])
                self.assertEqual(decoded.payload, b"payload")

    def test_oversized_signatures_rejected_before_verification(self):
        name = "TEST-LARGE-44"
        compact = jws.serialize_compact({"alg": name}, b"payload", self.key, algorithms=[name])
        flattened = jws.serialize_json({"protected": {"alg": name}}, b"payload", self.key, algorithms=[name])
        flattened["signature"] += "A"
        with patch.object(JWSRegistry.algorithms[name], "verify", side_effect=AssertionError("must not verify")):
            self.assertRaises(ExceededSizeError, jws.deserialize_compact, compact + "A", self.key, algorithms=[name])
            self.assertRaises(ExceededSizeError, jws.deserialize_json, flattened, self.key, algorithms=[name])

    def test_explicit_instance_limit_is_respected_during_extraction(self):
        name = "TEST-LARGE-44"
        value = jws.serialize_compact({"alg": name}, b"payload", self.key, algorithms=[name])
        registry = JWSRegistry(algorithms=[name])
        registry.max_signature_length = 512
        self.assertRaises(ExceededSizeError, jws.deserialize_compact, value, self.key, registry=registry)

    def test_compact_total_limit_remains_finite(self):
        registry = JWSRegistry(algorithms=["TEST-LARGE-44"])
        limit = registry.max_header_length + registry.max_payload_length + registry.max_signature_length
        registry.validate_compact_value_size(b"a" * limit)
        self.assertRaises(ExceededSizeError, registry.validate_compact_value_size, b"a" * (limit + 1))
