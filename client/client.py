"""
Secure Messaging Client (Core Logic)
"""

import socket
import json
import base64
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from crypto.hybrid_kem import HybridKEM
from crypto.message_crypto import MessageCrypto


def recvall(sock, n):
    """Receive exactly n bytes from socket"""
    data = b''
    while len(data) < n:
        packet = sock.recv(n - len(data))
        if not packet:
            return None
        data += packet
    return data


class SecureMessagingClient:
    def __init__(self, host='127.0.0.1', port=5555):
        self.host = host
        self.port = port
        self.client = None
        self.kem = HybridKEM()
        self.crypto = None
        self.connected = False
    
    def perform_key_exchange(self):
        """Perform a strict post-quantum key exchange with the server"""
        try:
            # Generate keypair
            public_keys, private_keys = self.kem.generate_keypair()
            
            # Serialize public keys to base64 for JSON
            public_keys_serialized = {
                'ml_kem_768': base64.b64encode(public_keys['ml_kem_768']).decode()
            }
            
            # Send to server
            data = json.dumps(public_keys_serialized).encode()
            self.client.send(len(data).to_bytes(4, 'big'))
            self.client.send(data)
            
            print("[KEX] Sent public keys to server")
            
            # Receive encapsulated secret
            length_bytes = recvall(self.client, 4)
            if not length_bytes:
                print("[KEX ERROR] Failed to receive response length")
                return False
                
            length = int.from_bytes(length_bytes, 'big')
            response_data = recvall(self.client, length)
            
            if not response_data:
                print("[KEX ERROR] Failed to receive response data")
                return False
            
            ciphertext_dict = json.loads(response_data.decode())
            
            # Decode from base64
            ciphertext = {
                'ml_kem_768': base64.b64decode(ciphertext_dict['ml_kem_768'])
            }
            
            print(f"[KEX] Received ciphertext")
            
            # Decapsulate shared secret
            shared_secret = self.kem.decapsulate(ciphertext, private_keys)
            
            print(f"[KEX] Success! Shared secret: {shared_secret.hex()[:32]}...")
            
            # Create message crypto
            self.crypto = MessageCrypto(shared_secret)
            return True
            
        except Exception as e:
            print(f"[KEX ERROR] Key exchange failed: {e}")
            import traceback
            traceback.print_exc()
            return False
    
    def connect(self, username):
        """Connect to server and authenticate"""
        try:
            self.client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.client.connect((self.host, self.port))
            print(f"[CLIENT] Connected to {self.host}:{self.port}")
            
            # Perform key exchange
            if not self.perform_key_exchange():
                self.client.close()
                return False
            
            # Send username (encrypted)
            encrypted_username = self.crypto.encrypt_message(username)
            self.client.send(len(encrypted_username).to_bytes(4, 'big'))
            self.client.send(encrypted_username)
            
            self.connected = True
            print(f"[CLIENT] Connected as {username}")
            return True
            
        except Exception as e:
            print(f"[CLIENT ERROR] Connection failed: {e}")
            import traceback
            traceback.print_exc()
            if self.client:
                self.client.close()
            return False
    
    def send_message(self, message):
        """Send encrypted message to server"""
        if not self.connected or not self.crypto:
            return False
        
        try:
            encrypted = self.crypto.encrypt_message(message)
            self.client.send(len(encrypted).to_bytes(4, 'big'))
            self.client.send(encrypted)
            return True
        except Exception as e:
            print(f"[CLIENT ERROR] Send failed: {e}")
            return False
    
    def receive_message(self):
        """Receive and decrypt message from server"""
        try:
            # Receive length
            length_bytes = recvall(self.client, 4)
            if not length_bytes:
                return None
            
            length = int.from_bytes(length_bytes, 'big')
            
            # Receive encrypted message
            encrypted = recvall(self.client, length)
            if not encrypted:
                return None
            
            # Decrypt
            message = self.crypto.decrypt_message(encrypted)
            return message
            
        except Exception as e:
            print(f"[CLIENT ERROR] Receive failed: {e}")
            return None
    
    def disconnect(self):
        """Disconnect from server"""
        if self.client:
            self.connected = False
            try:
                self.client.close()
            except:
                pass
