Changelog
=========

.. rst-class:: lead

    Here is the history of joserfc_ package releases.

.. _joserfc: https://pypi.org/project/joserfc/

----

.. module:: joserfc
    :noindex:

Unreleased
----------

- **JWK & JWS**: Add RFC 9964 AKP keys and optional ML-DSA-44, ML-DSA-65,
  and ML-DSA-87 signatures using ``cryptography``. Private JWKs use validated
  32-byte seeds; unsupported AKP algorithms are ignored in mixed key sets.
- **JWS**: Derive finite signature-size limits from explicitly allowed fixed-size
  algorithms, while retaining application-defined limits and existing defaults.
- **JWS**: Require an explicit ``None`` key for unsecured compact JWS, instead
  of silently ignoring a supplied key, key set, or resolver.
- **JWK**: Add ``KeySet.import_key_set(..., public_only=True)`` to reject
  private material in public verification key sets while preserving private
  key-set imports by default.
- **JWK**: Reject classical JWKs that claim an ML-DSA algorithm at import.
- Require ``cryptography>=48.0.0`` for native ML-DSA support.

1.8.0
-----

**Released on November 3, 2026**

- **JWT**: Reject non-finite and boolean NumericDate claims, and reject JWT payloads
  that are not JSON objects.
- **JWK**: Reject X.509 certificates and prefixed asymmetric public keys as oct keys.
- **JWS**: Require critical headers and RFC 7797 ``b64`` parameters to be protected,
  and require a consistent ``b64`` value across General JSON signatures.
- **JWE**: Generate fresh ECDH ephemeral keys for each encryption and reject an
  explicitly empty AAD member.
- Drop Python 3.10 support; Python 3.11 or newer is required.
- Preserve key subclasses in factory return types with ``typing.Self``.
- Improve claim validation type narrowing with ``typing.TypeGuard`` and refine
  password, native key, and equality annotations.

1.7.7
-----

**Released on October 19, 2026**

- **JWK**: Reject recognized DER, PEM, and SSH asymmetric public keys when
  importing oct keys, including public key bytes embedded in an oct JWK.
  Preserve warnings for input that only resembles an asymmetric key.
- Replace legacy union type hints with ``|`` syntax.

1.7.6
-----

**Released on October 19, 2026**

- **JWE**: Limit base64url-encoded additional authenticated data to 65,536 bytes
  before copying or decoding it in JSON serialization. Configure the limit with
  ``JWERegistry(max_aad_length=...)``.
- **JWT**: Reject non-string ``jti`` claims, including arrays containing an expected
  token ID, even when no claim options are configured.
- **JWT**: Report the correct claim name for invalid ``iss`` values.
- **JWS & JWE**: Validate compact token size before splitting it into segments.
- **JWK**: Handle key set equality comparisons with unrelated types.

1.7.5
-----

**Released on August 29, 2026**

- **JWK**: Ignore keys with unknown ``kty`` values when importing a key set.
- **JWE**: Add ``max_recipients`` to ``JWERegistry``.

1.7.4
-----

**Released on July 13, 2026**

- Reject JWS general JSON serialization when signatures is empty.
- Raises ``DecodeError`` when encrypted_key is None in JWE.

1.7.3
-----

**Released on July 8, 2026**

- Add default claims validation for ``iss``, ``sub`` and ``aud``.
- Add size validation even for self-provided payload.

1.7.2
-----

**Released on June 29, 2026**

- Avoid trailing padding for JWTs.

1.7.1
-----

**Released on June 8, 2026**

- **JWE**: use the original ``aad`` value for decrypting.

1.7.0
-----

**Released on June 2, 2026**

- Drop Python 3.9 support.
- Update type hints.
- **JWK**: export public key by default in ``.as_dict``, ``.as_pem``, ``.as_der`` methods.

1.6.9
-----

**Released on June 8, 2026**

- **JWE**: use the original ``aad`` value for decrypting.

1.6.8
-----

**Released on May 27, 2026**

- Reject empty OctKey.

1.6.7
-----

**Released on May 23, 2026**

- Update for type hints.

1.6.6
-----

**Released on May 18, 2026**

- **JWS**: validate payload size when ``b64=false``.

1.6.5
-----

**Released on May 3, 2026**

- **JWS**: increase registry's payload max size.

1.6.4
-----

**Released on April 13, 2026**

- **JWE**: remove ``InvalidCEKLengthError``.
- **JWK**: fix ``ECKey`` serialization.

1.6.3
-----

**Released on February 25, 2026**

- **JWE**: Set a max value for ``p2c`` header.

1.6.2
-----

**Released on February 16, 2026**

- **JWE**: Auto add ``kid`` to recipient.
- **JWE**: Use ``DeflateZipModel.MAX_SIZE`` to determine size limit.

1.6.1
-----

**Released on December 30, 2025**

- Deprecate ``InvalidTokenError``, please use ``InvalidClaimError`` instead.
- Convert ``ExpiredTokenError`` to inherit from ``ClaimError``.
- Improve on type hints.

1.6.0
-----

**Released on December 14, 2025**

- ``filter_algorithms`` ``names`` defaults to all algorithms. :pull:`79`.
- Replace ``JWSRegistry.guess_alg`` with ``JWSRegistry.guess_algorithm``.
- ``filter_algorithms`` and ``guess_alg`` supports ``KeySet`` objects. :pull:`81`.
- Improve ``generate_private_key`` method on Key's binding class.
- Raise ``InvalidKeyCurveError`` when generating ECKey with an invalid curve.
- Allow import key from cryptography native key types.
- Add ``ECKey.derive_key`` and ``OKPKey.derive_key`` class methods.

1.5.0
-----

**Released on November 30, 2025**

- Add ``Ed25519`` and ``Ed448`` algorithms per :ref:`rfc9864`, via :issue:`76`.
- Marked ``EdDSA`` algorithm as deprecated per :ref:`rfc9864`, via :issue:`76`.
- Add parameter ``default_type`` for :meth:`jwt.encode` method.

1.4.3
-----

**Released on November 19, 2025**

- Import ``bytes`` or ``str`` keys without specified key type, via :issue:`73`.

1.4.2
-----

**Released on November 17, 2025**

- Remove the original content from ``ExceededSizeError``.

1.4.1
-----

**Released on November 5, 2025**

- Add a base ``ClaimError`` for catching JWT claim validation errors.
- Show security warnings when importing weak OctKey and RSAKey.

1.4.0
-----

**Released on October 9, 2025**

- Improvements on type hints.
- Add python 3.14 support.

**Breaking changes**:

- Remove deprecated (since 1.2.0) ``rfcXXXX`` modules.
- Rename ``jwt.ClaimsRegistry`` to ``jwt.BaseClaimsRegistry``.

1.3.5
-----

**Released on November 18, 2025**

- Remove the original content from ``ExceededSizeError``.

1.3.4
-----

**Released on September 21, 2025**

- Add size limit for deserializing JWS content.
- Add size limit for decrypting JWE content.


1.3.3
-----

**Released on September 15, 2025**

- Reject ``crit`` header in unprotected headers.

1.3.2
-----

**Released on September 4, 2025**

- Returns the first key when multiple keys found in a key set.
- Validate if a "crit" header is supported in the registry.

1.3.1
-----

**Released on August 27, 2025**

- Fix ``jws.deserialize_json`` and ``jwe.decrypt_json``, preventing unprotected header
  overwriting protected header.

1.3.0
-----

**Released on August 25, 2025**

- Exporting all algorithms in ``joserfc.jwa`` module.
- Allow reusing ``JWTClaimsRegistry`` instance, via :issue:`68`.
- Added ``claim`` attribute on claim errors, via :issue:`69`.
- Added ``JWSRegistry.guess_alg`` method, via :issue:`49`.

**Breaking changes**:

- Remove Python 3.8 support.
- Rename JWS and JWE Algorithm model class names to prevent name conflicts.


1.2.2
-----

**Released on July 14, 2025**

- Fix typo for function name of Chacha20-Poly1305 registration, via :pull:`67`.
- Add claims partial list matching in ``JWTClaimRegistry.validate``, via :pull:`63`.

1.2.1
-----

**Released on July 10, 2025**

- Improve type hints on JWK module:

  - Overload type hints on ``jwk.import_key`` and ``jwk.generate_key``.
  - Return correct types on ``OctKey.import_key``, ``RSAKey.import_key``, and etc.

- Guess key with "alg" and "use" parameters.

1.2.0
-----

**Released on July 7, 2025**

- Added :ref:`rfc9278` JWK Thumbprint URI ``thumbprint_uri``.
- Show security warnings for ``none`` and ``RSA1_5`` algorithms.
- Show security warnings for ``OctKey.generate_key`` and ``RSAKey.generate_key``.
  when key size is too short, per `NIST SP 800-131A`_.

.. _`NIST SP 800-131A`: https://csrc.nist.gov/publications/detail/sp/800-131a/rev-2/final

**Breaking changes**:

- Enable "RFC7797" by default, use the ``joserfc.jws`` module directly.

  - Use ``joserfc.jws.serialize_compact`` instead of ``joserfc.rfc7797.serialize_compact``
  - Use ``joserfc.jws.deserialize_compact`` instead of ``joserfc.rfc7797.deserialize_compact``
  - Use ``joserfc.jws.serialize_json`` instead of ``joserfc.rfc7797.serialize_json``
  - Use ``joserfc.jws.deserialize_json`` instead of ``joserfc.rfc7797.deserialize_json``

- Convert ``joserfc.rfcXXXX`` to private modules ``joserfc._rfcXXXX``.

1.1.0
-----

**Released on May 24, 2025**

- Use "import as" to prioritize the modules for editors.
- Added parameter ``encoder_cls`` for ``jwt.encode`` and ``decoder_cls`` for ``jwt.decode``.
- Added ``none`` algorithm for JWS.
- Added ``jwk.import_key`` and ``jwk.generate_key`` aliases.

**Breaking changes**:

- Use ``ECKey.binding.register_curve`` to register new supported curves.
- Use ``UnsupportedAlgorithmError`` instead of ``ValueError`` in JWS/JWE registry.
- Use ``MissingKeyTypeError`` and ``InvalidKeyIdError`` for errors in JWK.
- Use ``UnsupportedHeaderError``, ``MissingHeaderError``, and ``MissingCritHeaderError`` for header validation.
- Respect RFC6749 character set in error descriptions.

1.0.4
-----

**Released on February 28, 2025**

- Use secrets module to generate random bytes.
- Use warnings for possible unsafe ``OctKey`` instead of raising error, via :issue:`32`.

1.0.3
-----

**Released on February 6, 2025**

- Allow using sha256, sha384, sha512 hash functions in thumbprint (RFC7638).

1.0.2
-----

**Released on January 20, 2025**

- Support import key from a certificate pem file.

1.0.1
-----

**Released on December 3, 2024**

- Throw an error on non-valid base64 strings.

1.0.0
-----

**Released on July 14, 2024**

- Fix type hints for strict mode.

0.12.0
------

**Released on June 15, 2024**

- Limit DEF decompress size to 250k bytes.
- Fix claims validation, via :issue:`23`.

0.11.1
------

**Released on June 4, 2024**

- Remove validating ``typ`` header with ``jwt.decode`` method.

0.11.0
------

**Released on June 4, 2024**

- ``jwe.decrypt_json`` allows to verify only one recipient.
- Prevent ``OctKey`` to import ``ssh-dss``.
- Deprecate use of string and bytes as key.

0.10.0
------

**Released on May 13, 2024**

- Change ``jwt.encode`` and ``jwt.decode`` to use JWS by default.

0.9.0
-----

**Released on November 16, 2023**

- Use ``os.urandom`` for ``OctKey.generate_key``.
- Add ``allow_blank`` for ``JWTClaimsRegistry``.
- Improve callable key for :meth:`~jwk.guess_key`.

0.8.0
-----

**Released on September 06, 2023**

- Add :ref:`ensure_kid` method on key models.
- Add ``auto_kid`` parameter on key model ``.generate_key`` method.
- Improvements on type hints

0.7.0
-----

**Released on August 14, 2023**

- Add "iat" claims validation in JWT.
- Add ``__bool__`` magic method on :class:`jwk.KeySet`.
- Raise ``InvalidExchangeKeyError`` for ``exchange_derive_key`` on Curve key.
- Improvements on type hints

0.6.0
-----

**Released on July 20, 2023**

- Huge improvements on type hints, via :user:`Viicos`.
- Do not mutate the header when ``jwt.encode``, via :issue:`6`.
- Register algorithms with their matched key types on key set.
- Improve error handling, raise proper errors.

**Breaking changes**:

- ``jws.JSONSignature`` is replaced by :class:`jws.GeneralJSONSignature`
  and :class:`jws.FlattenedJSONSignature`.
- ``jwe.JSONEncryption`` is replaced by :class:`jwe.GeneralJSONEncryption`
  and :class:`jwe.FlattenedJSONEncryption`.

0.5.0
-----

**Released on July 12, 2023**

- Add RFC7797 JSON Web Signature (JWS) Unencoded Payload Option
- Fix ``decrypt_json`` when there is no ``encrypted_key``
- Rename JWE CompleteJSONSerialization to GeneralJSONSerialization
- Rename ``JSONEncryption.flatten`` to ``.flattened``
- Load and dump RSA, EC, and OKP key with password
- Rename Curve key method: ``exchange_shared_key`` to ``exchange_derive_key``

0.4.0
-----

**Released on July 6, 2023**

- Change ``options`` to ``parameters`` for JWK methods
- Change ``JWSRegistry`` and ``JWERegistry`` parameters
- Guess ``sender_key`` from JWKs in JWE
- Add importing key from DER encoding bytes
- Fix JWS JSON serialization when members have only unprotected headers
- Check key type before processing algorithms of JWS and JWE

0.3.0
-----

**Released on June 29, 2023**

- Return ``str`` instead of ``bytes`` for JWS and JWE serializations
- Add a ``detach_content`` method for JWS
- Remove ``jwt.extract`` method, because ``extract`` won't work for JWE
- Add ``JWKRegistry`` for JWK
- Update ``JSONEncryption.add_recipient`` parameters
- Export register methods for JWE drafts

0.2.0
-----

**Released on June 25, 2023**

A beta release.

0.1.0
-----

**Released on March 5, 2023**

Initial release.
