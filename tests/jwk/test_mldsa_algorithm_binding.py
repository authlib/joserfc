from unittest import TestCase

from joserfc import jwk
from joserfc.errors import UnsupportedKeyAlgorithmError
from joserfc.jwk import ECKey, KeySet, OctKey, OKPKey, RSAKey
from tests.keys import read_key

ALGORITHMS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")


class TestMLDSAAlgorithmBinding(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = [
            ECKey.generate_key("P-256"),
            RSAKey.import_key(read_key("rsa-openssl-private.pem")),
            OKPKey.generate_key("Ed25519"),
            OctKey.generate_key(256),
        ]

    def test_classical_jwk_cannot_claim_mldsa_algorithm(self):
        for key in self.keys:
            for algorithm in ALGORITHMS:
                for private in (False, True):
                    with self.subTest(key_type=key.key_type, algorithm=algorithm, private=private):
                        data = {**key.as_dict(private=private), "alg": algorithm}
                        for importer in (jwk.import_key, jwk.JWKRegistry.import_key, type(key).import_key):
                            with self.assertRaisesRegex(UnsupportedKeyAlgorithmError, "requires an 'AKP' key"):
                                importer(data)

    def test_extra_parameters_cannot_assign_mldsa_to_classical_jwk(self):
        for key in self.keys:
            for algorithm in ALGORITHMS:
                with self.subTest(key_type=key.key_type, algorithm=algorithm):
                    for importer in (jwk.import_key, type(key).import_key):
                        self.assertRaises(
                            UnsupportedKeyAlgorithmError,
                            importer,
                            key.as_dict(),
                            parameters={"alg": algorithm},
                        )

    def test_mismatched_known_key_is_not_silently_skipped_in_jwks(self):
        valid = ECKey.generate_key("P-256", {"alg": "ES256"}).as_dict()
        for algorithm in ALGORITHMS:
            with self.subTest(algorithm=algorithm):
                malformed = {**valid, "alg": algorithm}
                self.assertRaises(
                    UnsupportedKeyAlgorithmError,
                    KeySet.import_key_set,
                    {"keys": [valid, malformed]},
                )

    def test_classical_and_extension_algorithms_remain_importable(self):
        algorithms = (("ES256", "ECDH-ES"), ("RS256", "PS256"), ("Ed25519", "EdDSA"), ("HS256", "A256KW"))
        for key, names in zip(self.keys, algorithms, strict=True):
            for algorithm in (*names, "example-extension-algorithm"):
                with self.subTest(key_type=key.key_type, algorithm=algorithm):
                    imported = jwk.import_key({**key.as_dict(), "alg": algorithm})
                    self.assertEqual(imported.key_type, key.key_type)
                    self.assertEqual(imported.alg, algorithm)
