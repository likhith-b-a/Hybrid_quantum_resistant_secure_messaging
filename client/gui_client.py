"""
GUI client for the secure messaging application.
"""

import os
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, scrolledtext

sys.path.insert(0, str(Path(__file__).parent.parent))

from client.client import SecureMessagingClient


def configure_tk_environment():
    """Point Tkinter at a usable Tcl/Tk installation when needed."""
    if os.environ.get("TCL_LIBRARY") and os.environ.get("TK_LIBRARY"):
        return

    candidates = [
        Path(sys.base_prefix) / "Library" / "lib",
        Path(sys.executable).resolve().parent.parent / "Library" / "lib",
    ]

    for base_dir in candidates:
        tcl_dir = base_dir / "tcl8.6"
        tk_dir = base_dir / "tk8.6"
        if tcl_dir.exists() and tk_dir.exists():
            os.environ.setdefault("TCL_LIBRARY", str(tcl_dir))
            os.environ.setdefault("TK_LIBRARY", str(tk_dir))
            return


class MessagingGUI:
    def __init__(self):
        self.client = None
        configure_tk_environment()
        self.root = tk.Tk()
        self.root.title("Quantum-Resistant Messenger")
        self.root.geometry("700x600")

        self.setup_ui()

    def setup_ui(self):
        """Setup the user interface."""
        conn_frame = tk.Frame(self.root, bg="#2c3e50", pady=10)
        conn_frame.pack(fill=tk.X)

        tk.Label(
            conn_frame,
            text="Quantum-Resistant Messenger",
            font=("Arial", 16, "bold"),
            bg="#2c3e50",
            fg="white",
        ).pack()

        tk.Label(
            conn_frame,
            text="ML-KEM-768 + ChaCha20-Poly1305",
            font=("Arial", 10),
            bg="#2c3e50",
            fg="#ecf0f1",
        ).pack()

        user_frame = tk.Frame(self.root, pady=10)
        user_frame.pack(fill=tk.X, padx=20)

        tk.Label(user_frame, text="Username:", font=("Arial", 11)).pack(side=tk.LEFT)

        self.username_entry = tk.Entry(user_frame, font=("Arial", 11), width=20)
        self.username_entry.pack(side=tk.LEFT, padx=10)

        self.connect_btn = tk.Button(
            user_frame,
            text="Connect",
            command=self.connect,
            bg="#27ae60",
            fg="white",
            font=("Arial", 11, "bold"),
            padx=20,
        )
        self.connect_btn.pack(side=tk.LEFT)

        self.info_btn = tk.Button(
            user_frame,
            text="Info",
            command=self.show_crypto_info,
            bg="#95a5a6",
            fg="white",
            font=("Arial", 10),
            padx=10,
        )
        self.info_btn.pack(side=tk.LEFT, padx=5)

        self.status_label = tk.Label(
            user_frame,
            text="Disconnected",
            fg="red",
            font=("Arial", 10),
        )
        self.status_label.pack(side=tk.LEFT, padx=10)

        chat_frame = tk.Frame(self.root)
        chat_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=10)

        tk.Label(
            chat_frame,
            text="Chat Messages (Decrypted):",
            font=("Arial", 11, "bold"),
        ).pack(anchor=tk.W)

        self.chat_display = scrolledtext.ScrolledText(
            chat_frame,
            font=("Consolas", 10),
            state=tk.DISABLED,
            wrap=tk.WORD,
            bg="#ecf0f1",
        )
        self.chat_display.pack(fill=tk.BOTH, expand=True, pady=5)

        input_frame = tk.Frame(self.root, pady=10)
        input_frame.pack(fill=tk.X, padx=20)

        tk.Label(input_frame, text="Message:", font=("Arial", 11)).pack(side=tk.LEFT)

        self.message_entry = tk.Entry(input_frame, font=("Arial", 11))
        self.message_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=10)
        self.message_entry.bind("<Return>", lambda _event: self.send_message())
        self.message_entry.config(state=tk.DISABLED)

        self.send_btn = tk.Button(
            input_frame,
            text="Send",
            command=self.send_message,
            bg="#3498db",
            fg="white",
            font=("Arial", 11, "bold"),
            padx=20,
            state=tk.DISABLED,
        )
        self.send_btn.pack(side=tk.LEFT)

        info_frame = tk.Frame(self.root, bg="#34495e", pady=5)
        info_frame.pack(fill=tk.X)

        tk.Label(
            info_frame,
            text="All messages are encrypted in transit. The server logs encrypted payloads only.",
            bg="#34495e",
            fg="white",
            font=("Arial", 9),
        ).pack()

    def connect(self):
        """Connect to the server."""
        username = self.username_entry.get().strip()
        if not username:
            messagebox.showwarning("Warning", "Please enter a username")
            return

        self.connect_btn.config(state=tk.DISABLED)
        self.display_message("Connecting to server...\n", "blue")
        self.display_message("Performing ML-KEM-768 key exchange...\n", "blue")

        def connect_thread():
            self.client = SecureMessagingClient()
            if self.client.connect(username):
                self.root.after(0, self.on_connected)
                self.receive_messages()
            else:
                self.root.after(0, self.on_connection_failed)

        threading.Thread(target=connect_thread, daemon=True).start()

    def on_connected(self):
        """Called when connection succeeds."""
        self.display_message("Connected successfully.\n", "green")
        self.display_message("Quantum-resistant session established.\n\n", "green")

        self.status_label.config(text="Connected", fg="green")
        self.message_entry.config(state=tk.NORMAL)
        self.send_btn.config(state=tk.NORMAL)
        self.username_entry.config(state=tk.DISABLED)
        self.message_entry.focus()

    def on_connection_failed(self):
        """Called when connection fails."""
        self.display_message("Connection failed.\n", "red")
        self.connect_btn.config(state=tk.NORMAL)

    def send_message(self):
        """Send a message."""
        message = self.message_entry.get().strip()
        if not message:
            return

        if self.client and self.client.send_message(message):
            self.display_message(f"You: {message}\n", "darkblue")
            self.message_entry.delete(0, tk.END)
        else:
            self.display_message("Failed to send message.\n", "red")

    def receive_messages(self):
        """Receive messages in the background."""

        def receive_thread():
            while self.client and self.client.connected:
                message = self.client.receive_message()
                if message:
                    self.root.after(
                        0, lambda m=message: self.display_message(f"{m}\n", "black")
                    )
                else:
                    break

            self.root.after(0, self.on_disconnected)

        threading.Thread(target=receive_thread, daemon=True).start()

    def on_disconnected(self):
        """Called when disconnected."""
        self.display_message("\nDisconnected from server.\n", "red")
        self.status_label.config(text="Disconnected", fg="red")
        self.message_entry.config(state=tk.DISABLED)
        self.send_btn.config(state=tk.DISABLED)
        self.username_entry.config(state=tk.NORMAL)
        self.connect_btn.config(state=tk.NORMAL)

    def display_message(self, message, color="black"):
        """Display a message in the chat window."""
        self.chat_display.config(state=tk.NORMAL)
        self.chat_display.insert(tk.END, message)

        if color != "black":
            start_idx = self.chat_display.index(f"end-{len(message) + 1}c")
            end_idx = self.chat_display.index("end-1c")
            self.chat_display.tag_add(color, start_idx, end_idx)
            self.chat_display.tag_config(color, foreground=color)

        self.chat_display.see(tk.END)
        self.chat_display.config(state=tk.DISABLED)

    def show_crypto_info(self):
        """Display cryptographic configuration."""
        try:
            from crypto.hybrid_kem import HybridKEM

            kem = HybridKEM()
            info = kem.get_info()

            msg = "Cryptographic Configuration\n\n"
            msg += f"Security Level: {info['security_level']}\n\n"
            msg += "Algorithms:\n"
            for algo in info["algorithms"]:
                msg += f"  - {algo}\n"
            msg += f"\nShared Secret: {info['shared_secret_size']} bytes\n"
            msg += "Message Encryption: ChaCha20-Poly1305\n"

            messagebox.showinfo("Crypto Info", msg)
        except Exception as exc:
            messagebox.showerror("Error", f"Failed to get crypto info: {exc}")

    def run(self):
        """Start the GUI."""
        self.root.protocol("WM_DELETE_WINDOW", self.on_closing)
        self.root.mainloop()

    def on_closing(self):
        """Handle window closing."""
        if self.client:
            self.client.disconnect()
        self.root.destroy()


if __name__ == "__main__":
    try:
        app = MessagingGUI()
        app.run()
    except tk.TclError as exc:
        raise SystemExit(
            "Tkinter could not start. Please repair the local Tcl/Tk installation "
            f"for this Python environment. Details: {exc}"
        )
