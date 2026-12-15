from cryptography.exceptions import InvalidSignature

from .._rfc7515.model import JWSAlgModel
from ..errors import UnsupportedKeyAlgorithmError
from .akp_key import AKPKey, LiteralAlgorithms, get_parameter_set


class MLDSAAlgorithm(JWSAlgModel):
    """Pure ML-DSA with an empty context, as required by RFC 9964."""

    key_type = "AKP"

    def __init__(self, algorithm: LiteralAlgorithms):
        parameters = get_parameter_set(algorithm)
        self.name = parameters.name
        self.description = f"ML-DSA using the {algorithm} parameter set"
        self.signature_size = parameters.signature_size

    def check_key(self, key: AKPKey) -> None:
        super().check_key(key)
        if key.algorithm != self.name:
            raise UnsupportedKeyAlgorithmError(f"Key parameter set does not match '{self.name}'")

    def sign(self, msg: bytes, key: AKPKey) -> bytes:
        self.check_key(key)
        return key.get_op_key("sign").sign(msg, context=b"")

    def verify(self, msg: bytes, sig: bytes, key: AKPKey) -> bool:
        self.check_key(key)
        public_key = key.get_op_key("verify")
        if len(sig) != self.signature_size:
            return False
        try:
            public_key.verify(sig, msg, context=b"")
            return True
        except InvalidSignature:
            return False


JWS_ALGORITHMS = [MLDSAAlgorithm("ML-DSA-44"), MLDSAAlgorithm("ML-DSA-65"), MLDSAAlgorithm("ML-DSA-87")]
