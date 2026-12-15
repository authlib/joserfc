from copy import deepcopy
from unittest import TestCase
from unittest.mock import patch

from joserfc.errors import InvalidKeyIdError, InvalidKeyTypeError, KeyParameterError, MissingKeyError
from joserfc.jwk import AKPKey, ECKey, JWKRegistry, KeySet, OctKey, OKPKey, RSAKey
from tests.keys import read_key

KeySet.algorithm_keys["RS256"] = ["RSA"]


class TestKeySet(TestCase):
    def test_import_empty_key_set(self):
        self.assertRaises(MissingKeyError, KeySet.import_key_set, {"keys": []})

    def test_import_key_set_ignores_unknown_kty(self):
        # RFC 7517 Section 5: a key with an unrecognised "kty" is ignored, not fatal.
        jwks = {
            "keys": [
                {"kty": "unknown", "alg": "X", "kid": "unknown"},
                {"kty": ["RSA"], "alg": "X", "kid": "invalid-list"},
                {"kty": 123, "alg": "X", "kid": "invalid-int"},
                {"kty": "oct", "k": "MDEyMzQ1Njc4OWFiY2RlZg", "kid": "classical"},
            ]
        }
        key_set = KeySet.import_key_set(jwks)
        self.assertEqual(len(key_set.keys), 1)
        self.assertEqual(key_set.keys[0].kid, "classical")

    def test_generate_and_import_key_set(self):
        jwks1 = KeySet.generate_key_set("RSA", 2048)
        self.assertEqual(len(jwks1.keys), 4)

        for key in jwks1.keys:
            # we will ensure kid when generating the key set
            self.assertIsNotNone(key.kid)

        jwks1_data = jwks1.as_dict(private=True)
        self.assertEqual(list(jwks1_data.keys()), ["keys"])
        for d1 in jwks1_data["keys"]:
            self.assertIn("d", d1)

        for d1 in jwks1.as_dict(private=False)["keys"]:
            self.assertNotIn("d", d1)

        jwks2 = KeySet.import_key_set(jwks1_data)
        self.assertEqual(len(jwks2.keys), 4)

    def test_public_only_rejects_private_keys_without_changing_default_import(self):
        keys = [
            RSAKey.import_key(read_key("rsa-openssl-private.pem")),
            ECKey.generate_key("P-256"),
            OKPKey.generate_key("Ed25519"),
            OctKey.generate_key(256),
            *(AKPKey.generate_key(alg) for alg in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")),
        ]
        for key in keys:
            with self.subTest(kty=key.key_type, alg=key.alg):
                value = {"keys": [key.as_dict(private=True)]}
                original = deepcopy(value)
                imported = KeySet.import_key_set(value)
                self.assertTrue(imported.keys[0].is_private)
                self.assertEqual(KeySet.import_key_set(value, public_only=False), imported)
                with self.assertRaises(KeyParameterError) as caught:
                    KeySet.import_key_set(value, public_only=True)
                self.assertEqual(
                    str(caught.exception),
                    "key_parameter: Private key material is not allowed in a public key set",
                )
                self.assertEqual(value, original)

    def test_public_only_imports_mixed_public_keys_and_ignores_unknown_types(self):
        keys = [
            RSAKey.import_key(read_key("rsa-openssl-public.pem")),
            ECKey.generate_key("P-256", private=False),
            OKPKey.generate_key("Ed25519", private=False),
            *(AKPKey.generate_key(alg, private=False) for alg in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")),
        ]
        value = {
            "keys": [
                {"kty": "unknown", "priv": "opaque-future-key"},
                {"kty": ["RSA"]},
                {"kty": 123},
                {"kty": "AKP", "alg": "future-algorithm", "pub": "opaque-public-key"},
                *(key.as_dict() for key in keys),
            ]
        }
        original = deepcopy(value)
        imported = KeySet.import_key_set(value, {"use": "sig"}, public_only=True)
        self.assertEqual([key.thumbprint() for key in imported], [key.thumbprint() for key in keys])
        self.assertTrue(all(not key.is_private for key in imported))
        self.assertTrue(all(key.get("use") == "sig" for key in imported))
        self.assertEqual(value, original)

    def test_public_only_skips_non_dict_entries(self):
        key = ECKey.generate_key("P-256", private=False)
        value = {"keys": [key.as_dict(), 123, None, "invalid", []]}
        imported = KeySet.import_key_set(value, public_only=True)
        self.assertEqual(len(imported.keys), 1)
        self.assertEqual(imported.keys[0].thumbprint(), key.thumbprint())

    def test_public_only_rejects_partial_private_material_before_import(self):
        private_members = {
            "RSA": ("d", "p", "q", "dp", "dq", "qi", "oth"),
            "EC": ("d",),
            "OKP": ("d",),
            "AKP": ("priv",),
            "oct": ("k",),
        }
        for key_type, members in private_members.items():
            for member in members:
                with self.subTest(kty=key_type, member=member):
                    value = {"keys": [{"kty": key_type, member: "private-material-sentinel"}]}
                    with self.assertRaisesRegex(KeyParameterError, "Private key material is not allowed") as caught:
                        KeySet.import_key_set(value, public_only=True)
                    self.assertNotIn("private-material-sentinel", str(caught.exception))

    def test_public_only_rejects_private_unknown_akp_algorithm(self):
        value = {
            "keys": [
                ECKey.generate_key("P-256", private=False).as_dict(),
                {"kty": "AKP", "alg": "future-algorithm", "pub": "opaque", "priv": "private-material-sentinel"},
            ]
        }
        self.assertEqual(len(KeySet.import_key_set(value).keys), 1)
        with self.assertRaisesRegex(KeyParameterError, "Private key material is not allowed"):
            KeySet.import_key_set(value, public_only=True)

    def test_public_only_rejects_private_material_in_parameters(self):
        value = {"keys": [ECKey.generate_key("P-256", private=False).as_dict()]}
        parameters = {"d": "private-material-sentinel"}
        original = deepcopy(parameters)
        with self.assertRaisesRegex(KeyParameterError, "Private key material is not allowed"):
            KeySet.import_key_set(value, parameters, public_only=True)
        self.assertEqual(parameters, original)

    def test_public_only_checks_keys_returned_by_the_registry(self):
        key = ECKey.generate_key("P-256")
        value = {"keys": [key.as_dict()]}
        with patch.object(JWKRegistry, "import_key", return_value=key):
            with self.assertRaisesRegex(KeyParameterError, "Private key material is not allowed"):
                KeySet.import_key_set(value, public_only=True)

    def test_generate_key_set_errors(self):
        self.assertRaises(InvalidKeyTypeError, KeySet.generate_key_set, "NOT_FOUND", 2048)

    def test_initialize_key_set(self):
        keys = []
        pem1 = read_key("rsa-openssl-public.pem")
        keys.append(RSAKey.import_key(pem1))
        pem2 = read_key("ec-p256-private.pem")
        keys.append(ECKey.import_key(pem2))

        jwks = KeySet(keys)
        for d1 in jwks.as_dict(private=False)["keys"]:
            self.assertNotIn("d", d1)

        self.assertRaises(ValueError, jwks.as_dict, private=True)

    def test_random_key(self):
        key_set = KeySet.generate_key_set("oct", 8, count=1)
        key1 = key_set.pick_random_key("INVALID")
        self.assertIsNotNone(key1)
        key2 = key_set.pick_random_key("RS256")
        self.assertIsNone(key2)
        key3 = key_set.pick_random_key()
        self.assertIsNotNone(key3)

    def test_key_set_methods(self):
        key_set = KeySet.generate_key_set("oct", 8)
        jwks = key_set.as_dict(custom="hi")
        self.assertIn("keys", jwks)
        key = jwks["keys"][0]
        self.assertEqual(key["custom"], "hi")

        k1 = key_set.get_by_kid(key["kid"])
        self.assertEqual(k1.kid, key["kid"])
        self.assertRaises(InvalidKeyIdError, key_set.get_by_kid, "invalid")

        key_set = KeySet.generate_key_set("oct", 8, count=1)
        k2 = key_set.get_by_kid()
        self.assertIsInstance(k2, OctKey)

    def test_get_by_kid_without_kid(self):
        rsa_key = RSAKey.generate_key(2048, private=False, auto_kid=True)
        other_rsa_key = RSAKey.generate_key(2048, {"alg": "RS384"}, private=False, auto_kid=True)
        ec_key = ECKey.generate_key("P-256", private=False, auto_kid=True)
        key_set = KeySet([rsa_key, other_rsa_key, ec_key])

        # only one key can be used with the algorithm
        self.assertIs(key_set.get_by_kid(None, {"alg": "RS256"}), rsa_key)
        self.assertIs(key_set.get_by_kid(None, {"alg": "ES256"}), ec_key)

        # several keys can be used with the algorithm
        self.assertRaises(InvalidKeyIdError, key_set.get_by_kid, None, {"alg": "RS384"})
        self.assertRaises(InvalidKeyIdError, key_set.get_by_kid, None)

        # no key can be used with the algorithm
        self.assertRaises(InvalidKeyIdError, key_set.get_by_kid, None, {"alg": "HS256"})

    def test_key_set_bool(self):
        key_set = KeySet([])
        self.assertFalse(key_set)

        key_set = KeySet([OctKey.generate_key()])
        self.assertTrue(key_set)

    def test_key_set_iter(self):
        key_set = KeySet.generate_key_set("RSA", 2048)
        for k in key_set:
            self.assertEqual(k.key_type, "RSA")

    def test_key_eq_with_same_keys(self):
        key_set1 = KeySet.generate_key_set("RSA", 2048)
        key_set2 = KeySet(key_set1.keys)
        self.assertIsNot(key_set1, key_set2)
        self.assertEqual(key_set1, key_set2)

    def test_key_eq_with_new_keys(self):
        key_set1 = KeySet.generate_key_set("RSA", 2048)
        key_set2 = KeySet([RSAKey.import_key(k.as_dict(private=True)) for k in key_set1])
        self.assertIsNot(key_set1, key_set2)
        self.assertEqual(key_set1, key_set2)

    def test_key_set_eq_with_unrelated_type(self):
        key_set = KeySet.generate_key_set("oct", 8, count=1)
        self.assertFalse(key_set == "foo")
        self.assertNotEqual(key_set, "foo")
