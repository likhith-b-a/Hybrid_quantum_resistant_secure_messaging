"""
Secure messaging server with an ML-KEM-768 handshake.
"""

import socket
import threading
import json
import base64
from datetime import datetime
from pathlib import Path
import sys
import warnings

warnings.filterwarnings("ignore")


sys.path.insert(0, str(Path(__file__).parent.parent))

from crypto.hybrid_kem import HybridKEM
from crypto.message_crypto import MessageCrypto


def recvall(conn, n):
    """Receive exactly n bytes from socket"""
    data = b''
    while len(data) < n:
        packet = conn.recv(n - len(data))
        if not packet:
            return None
        data += packet
    return data


class SecureMessagingServer:
    def __init__(self, host="127.0.0.1", port=5555):
        self.host = host
        self.port = port
        self.clients = {}
        self.lock = threading.Lock()
        self.kem = HybridKEM()

        self.log_dir = Path(__file__).parent / "logs"
        self.log_dir.mkdir(exist_ok=True)
        self.log_file = self.log_dir / "encrypted_messages.log"

        print(f"[SERVER] Running on {host}:{port}")
        print(f"[SERVER] Log file: {self.log_file}")

    def log_encrypted_message(self, username, encrypted_package):
        """Log the entire encrypted package"""
        # Extract nonce for logging
        nonce_length = encrypted_package[0]
        nonce = encrypted_package[1:1+nonce_length]
        ciphertext = encrypted_package[1+nonce_length:]
        
        entry = {
            "time": datetime.now().isoformat(),
            "user": username,
            "nonce": nonce.hex(),
            "ciphertext": ciphertext.hex(),
            "length": len(ciphertext)
        }
        with open(self.log_file, "a") as f:
            f.write(json.dumps(entry) + "\n")

    def handle_key_exchange(self, conn):
        """Perform a strict post-quantum key exchange with the client"""
        try:
            # Receive client public keys
            length_bytes = recvall(conn, 4)
            if not length_bytes:
                return None

            length = int.from_bytes(length_bytes, "big")
            data = recvall(conn, length)
            if not data:
                return None
                
            client_keys = json.loads(data.decode())

            # Decode Base64 keys
            client_keys["ml_kem_768"] = base64.b64decode(client_keys["ml_kem_768"])

            print(
                "[KEX] Client public keys received "
                f"(ML-KEM-768: {len(client_keys['ml_kem_768'])} bytes)"
            )

            # Post-quantum encapsulation
            ciphertext, shared_secret = self.kem.encapsulate(client_keys)

            # Encode ciphertext to base64 for JSON
            response = {
                "ml_kem_768": base64.b64encode(ciphertext["ml_kem_768"]).decode()
            }

            resp_bytes = json.dumps(response).encode()
            conn.send(len(resp_bytes).to_bytes(4, "big"))
            conn.send(resp_bytes)

            print("[KEX] Shared secret established")

            return MessageCrypto(shared_secret)

        except Exception as e:
            print(f"[KEX ERROR] {e}")
            import traceback
            traceback.print_exc()
            return None

    def broadcast(self, msg, sender_conn):
        """Broadcast message to all clients except sender"""
        with self.lock:
            for conn, info in list(self.clients.items()):
                if conn == sender_conn:
                    continue
                try:
                    encrypted = info["crypto"].encrypt_message(msg)
                    conn.send(len(encrypted).to_bytes(4, "big"))
                    conn.send(encrypted)
                except Exception as e:
                    print(f"[BROADCAST ERROR] {e}")

    def handle_client(self, conn, addr):
        """Handle individual client connection"""
        print(f"[NEW CLIENT] {addr}")

        try:
            # Perform key exchange
            crypto = self.handle_key_exchange(conn)
            if not crypto:
                print(f"[ERROR] Key exchange failed for {addr}")
                conn.close()
                return

            # Receive username
            length = int.from_bytes(recvall(conn, 4), "big")
            enc_username = recvall(conn, length)
            if not enc_username:
                conn.close()
                return
                
            username = crypto.decrypt_message(enc_username)

            with self.lock:
                self.clients[conn] = {"username": username, "crypto": crypto}

            print(f"[CONNECTED] {username}")
            self.broadcast(f"{username} joined the chat", conn)

            # Message loop
            while True:
                length_bytes = recvall(conn, 4)
                if not length_bytes:
                    break

                msg_len = int.from_bytes(length_bytes, "big")
                encrypted_msg = recvall(conn, msg_len)
                if not encrypted_msg:
                    break

                # Log the encrypted message
                self.log_encrypted_message(username, encrypted_msg)

                # Decrypt message
                message = crypto.decrypt_message(encrypted_msg)
                print(f"[{username}] {message}")

                # Broadcast to others
                self.broadcast(f"{username}: {message}", conn)

        except Exception as e:
            print(f"[CLIENT ERROR] {e}")
            import traceback
            traceback.print_exc()

        finally:
            with self.lock:
                if conn in self.clients:
                    uname = self.clients[conn]["username"]
                    del self.clients[conn]
                    print(f"[DISCONNECTED] {uname}")
                    self.broadcast(f"{uname} left the chat", conn)
            conn.close()

    def start(self):
        """Start the server"""
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((self.host, self.port))
        server.listen()

        print(f"[SERVER] Listening on {self.host}:{self.port}")

        try:
            while True:
                conn, addr = server.accept()
                threading.Thread(target=self.handle_client, args=(conn, addr), daemon=True).start()
        except KeyboardInterrupt:
            print("\n[SERVER] Shutting down...")
        finally:
            server.close()


if __name__ == "__main__":
    SecureMessagingServer().start()
