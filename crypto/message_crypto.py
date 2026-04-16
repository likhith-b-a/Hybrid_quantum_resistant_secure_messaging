"""
Message encryption using ChaCha20-Poly1305.
"""

import os
import struct
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


import warnings

warnings.filterwarnings("ignore")

class MessageCrypto:
    """
    Handles message encryption/decryption using ChaCha20-Poly1305.
    """
    
    def __init__(self, shared_secret):
        """
        Initialize with shared secret from key exchange
        """
        # Derive a 256-bit AEAD key from the session secret.
        self.key = self._derive_key(shared_secret)
        self.cipher = ChaCha20Poly1305(self.key)
    
    def _derive_key(self, shared_secret):
        """
        Derive 256-bit encryption key from shared secret
        """
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,  # 256 bits for ChaCha20
            salt=None,
            info=b'message-encryption-v1'
        )
        return hkdf.derive(shared_secret)
    
    def encrypt(self, plaintext):
        """
        Encrypt a message
        Returns: (nonce, ciphertext)
        """
        if isinstance(plaintext, str):
            plaintext = plaintext.encode('utf-8')
        
        # ChaCha20-Poly1305 uses a 96-bit nonce.
        nonce = os.urandom(12)
        
        # Encrypt with authentication
        ciphertext = self.cipher.encrypt(nonce, plaintext, None)
        
        return nonce, ciphertext
    
    def decrypt(self, nonce, ciphertext):
        """
        Decrypt a message
        Returns: plaintext (bytes)
        """
        try:
            plaintext = self.cipher.decrypt(nonce, ciphertext, None)
            return plaintext
        except Exception as e:
            raise ValueError(f"Decryption failed: {e}")
    
    def encrypt_message(self, message):
        """
        Encrypt and package a message
        Returns: bytes (nonce + ciphertext)
        """
        nonce, ciphertext = self.encrypt(message)
        
        # Package: nonce_length (1 byte) + nonce + ciphertext
        return struct.pack('B', len(nonce)) + nonce + ciphertext
    
    def decrypt_message(self, package):
        """
        Unpackage and decrypt a message
        Returns: str
        """
        # Unpackage
        nonce_length = struct.unpack('B', package[0:1])[0]
        nonce = package[1:1+nonce_length]
        ciphertext = package[1+nonce_length:]
        
        # Decrypt
        plaintext = self.decrypt(nonce, ciphertext)
        return plaintext.decode('utf-8')
