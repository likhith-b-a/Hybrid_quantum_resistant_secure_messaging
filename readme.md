# Quantum-Resistant Secure Messaging Application

## Overview
This project demonstrates a secure messaging application using:
- `ML-KEM-768`: NIST-standardized post-quantum key encapsulation
- `ChaCha20-Poly1305`: authenticated message encryption
- `HKDF-SHA256`: session-key derivation

## Features
- Strict post-quantum handshake with no classical-only fallback
- Multi-client messaging server
- Server-side encrypted message logging
- Desktop GUI client

## Security Architecture

### Key Exchange Flow
1. Client generates an `ML-KEM-768` keypair.
2. Client sends the public key to the server.
3. Server encapsulates a shared secret to that public key.
4. Both sides derive the same 64-byte session secret with `HKDF-SHA256`.

### Message Encryption
- Algorithm: `ChaCha20-Poly1305`
- Nonce: 12 random bytes per message
- Packaging: `nonce_length || nonce || ciphertext`

## Installation

```bash
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```
