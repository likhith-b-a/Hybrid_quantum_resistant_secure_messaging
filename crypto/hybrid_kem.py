"""
Post-quantum key encapsulation built around ML-KEM-768.
"""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:
    from pqcrypto.kem.ml_kem_768 import decrypt, encrypt, generate_keypair

    PQC_AVAILABLE = True
    PQC_ALGORITHM = "ML-KEM-768"
except ImportError:
    PQC_AVAILABLE = False
    PQC_ALGORITHM = None


class HybridKEM:
    """
    Backwards-compatible wrapper around a strict post-quantum KEM.

    The class name is preserved to avoid touching the rest of the app, but the
    session secret is now established exclusively with ML-KEM-768.
    """

    def __init__(self, require_pqc=True):
        self.pqc_available = PQC_AVAILABLE
        self.pqc_algorithm = PQC_ALGORITHM
        self.require_pqc = require_pqc

        if self.require_pqc and not self.pqc_available:
            raise RuntimeError(
                "ML-KEM-768 support is required for this chat application."
            )

    def generate_keypair(self):
        """Generate an ML-KEM-768 keypair."""
        if not self.pqc_available:
            raise RuntimeError("ML-KEM-768 is unavailable")

        public_key, private_key = generate_keypair()

        public_keys = {"ml_kem_768": public_key}
        private_keys = {"ml_kem_768": private_key}

        print(
            f"[KEM] Generated {self.pqc_algorithm} keypair "
            f"(pk: {len(public_key)} bytes)"
        )
        return public_keys, private_keys

    def encapsulate(self, public_keys):
        """Encapsulate a shared secret using ML-KEM-768."""
        if not self.pqc_available:
            raise RuntimeError("ML-KEM-768 is unavailable")

        recipient_key = public_keys.get("ml_kem_768")
        if not recipient_key:
            raise ValueError("Recipient ML-KEM-768 public key is missing")

        ciphertext_bytes, shared_secret = encrypt(recipient_key)
        combined_secret = self._combine_secrets(shared_secret)

        print(
            f"[KEM] {self.pqc_algorithm} encapsulation: "
            f"ct={len(ciphertext_bytes)} bytes, ss={len(shared_secret)} bytes"
        )

        ciphertext = {"ml_kem_768": ciphertext_bytes}
        return ciphertext, combined_secret

    def decapsulate(self, ciphertext, private_keys):
        """Decapsulate a shared secret using ML-KEM-768."""
        if not self.pqc_available:
            raise RuntimeError("ML-KEM-768 is unavailable")

        ciphertext_bytes = ciphertext.get("ml_kem_768")
        private_key = private_keys.get("ml_kem_768")
        if not ciphertext_bytes or private_key is None:
            raise ValueError("ML-KEM-768 ciphertext/private key is missing")

        shared_secret = decrypt(private_key, ciphertext_bytes)
        combined_secret = self._combine_secrets(shared_secret)

        print(
            f"[KEM] {self.pqc_algorithm} decapsulation: "
            f"ss={len(shared_secret)} bytes"
        )
        return combined_secret

    def _combine_secrets(self, pq_secret):
        """Derive the final session secret from the ML-KEM shared secret."""
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=None,
            info=b"ml-kem-768-session-v1",
        )
        return hkdf.derive(pq_secret)

    def get_info(self):
        """Return the active cryptographic configuration."""
        return {
            "pqc_available": self.pqc_available,
            "pqc_algorithm": self.pqc_algorithm,
            "security_level": "Quantum-Resistant (strict PQC handshake)",
            "shared_secret_size": 64,
            "algorithms": [
                self.pqc_algorithm if self.pqc_available else "ML-KEM-768 (unavailable)",
                "ChaCha20-Poly1305",
                "HKDF-SHA256",
            ],
        }


if __name__ == "__main__":
    print("=" * 60)
    print("ML-KEM TEST")
    print("=" * 60)

    kem = HybridKEM()
    info = kem.get_info()

    print("\n[CONFIG]")
    for key, value in info.items():
        print(f"  {key}: {value}")

    print("\n[RECIPIENT] Generating keypair...")
    public_keys, private_keys = kem.generate_keypair()

    print("\n[SENDER] Encapsulating shared secret...")
    ciphertext, sender_secret = kem.encapsulate(public_keys)

    print("\n[RECIPIENT] Decapsulating shared secret...")
    recipient_secret = kem.decapsulate(ciphertext, private_keys)

    print("\n[VERIFY]")
    print(f"  Sender secret:    {sender_secret.hex()[:64]}...")
    print(f"  Recipient secret: {recipient_secret.hex()[:64]}...")
    print(f"  Secrets match:    {sender_secret == recipient_secret}")
