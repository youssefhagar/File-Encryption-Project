import os
import json
import base64
import hashlib
from tkinter import filedialog, messagebox

import customtkinter as ctk
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding as sym_padding, hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

DEFAULT_PUBLIC_KEY = "public_key.pem"
DEFAULT_PRIVATE_KEY = "private_key.pem"

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


class ShareGuardApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("ShareGuard — Hybrid File Encryption Suite")
        self.geometry("920x740")
        self.minsize(840, 680)

        self.encrypt_file_path = None
        self.decrypt_file_path = None
        self.public_key_path = DEFAULT_PUBLIC_KEY
        self.private_key_path = DEFAULT_PRIVATE_KEY

        self._build_layout()
        self._ensure_rsa_keys()
        self._refresh_key_info()

    def _build_layout(self):
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.pack(fill="x", padx=24, pady=(18, 10))

        title_col = ctk.CTkFrame(header, fg_color="transparent")
        title_col.pack(side="left", anchor="w")

        ctk.CTkLabel(
            title_col,
            text="ShareGuard",
            font=ctk.CTkFont(family="Segoe UI", size=24, weight="bold"),
            text_color="#38bdf8",
        ).pack(anchor="w")

        ctk.CTkLabel(
            title_col,
            text="AES-256-CBC (Encryption)  •  RSA-2048 OAEP (Key Exchange)  •  SHA-256 (Integrity)",
            font=ctk.CTkFont(size=12),
            text_color="gray70",
        ).pack(anchor="w")

        self.theme_switch = ctk.CTkSwitch(
            header,
            text="Dark Mode",
            command=self._toggle_theme,
            onvalue="dark",
            offvalue="light",
        )
        self.theme_switch.select()
        self.theme_switch.pack(side="right", anchor="e")

        self.tabview = ctk.CTkTabview(self, corner_radius=12, height=340)
        self.tabview.pack(fill="x", padx=24, pady=(6, 12))

        self.tab_encrypt = self.tabview.add("Encrypt")
        self.tab_decrypt = self.tabview.add("Decrypt & Verify")
        self.tab_keys = self.tabview.add("RSA Keys")

        self._build_encrypt_tab()
        self._build_decrypt_tab()
        self._build_keys_tab()

        log_header = ctk.CTkFrame(self, fg_color="transparent")
        log_header.pack(fill="x", padx=24, pady=(4, 4))

        ctk.CTkLabel(
            log_header,
            text="Live Cryptographic Process Log",
            font=ctk.CTkFont(size=13, weight="bold"),
        ).pack(side="left")

        ctk.CTkButton(
            log_header,
            text="Clear Log",
            width=90,
            height=26,
            fg_color="gray30",
            hover_color="gray40",
            command=self.clear_log,
        ).pack(side="right")

        self.log_box = ctk.CTkTextbox(
            self,
            font=ctk.CTkFont(family="Consolas", size=12),
            corner_radius=10,
            activate_scrollbars=True,
        )
        self.log_box.pack(fill="both", expand=True, padx=24, pady=(0, 20))
        self.log_box.configure(state="disabled")

        self.log_box.tag_config("step", foreground="#38bdf8")
        self.log_box.tag_config("success", foreground="#4ade80")
        self.log_box.tag_config("error", foreground="#f87171")
        self.log_box.tag_config("warn", foreground="#fbbf24")
        self.log_box.tag_config("info", foreground="#cbd5e1")

    def _build_encrypt_tab(self):
        tab = self.tab_encrypt

        ctk.CTkLabel(
            tab, text="Target File (PDF, Image, TXT, or Any File):", font=ctk.CTkFont(weight="bold")
        ).pack(anchor="w", padx=12, pady=(8, 4))

        file_row = ctk.CTkFrame(tab, fg_color="transparent")
        file_row.pack(fill="x", padx=12, pady=(0, 10))

        self.enc_file_entry = ctk.CTkEntry(
            file_row, placeholder_text="No file selected...", state="readonly"
        )
        self.enc_file_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))

        ctk.CTkButton(
            file_row, text="Browse File", width=130, command=self.select_encrypt_file
        ).pack(side="right")

        ctk.CTkLabel(
            tab,
            text="AES Encryption Key / Passphrase (Optional — auto-generated if empty):",
            font=ctk.CTkFont(weight="bold"),
        ).pack(anchor="w", padx=12, pady=(4, 4))

        key_row = ctk.CTkFrame(tab, fg_color="transparent")
        key_row.pack(fill="x", padx=12, pady=(0, 10))

        self.aes_key_entry = ctk.CTkEntry(
            key_row,
            placeholder_text="Enter custom key or leave empty for secure random 256-bit key...",
            font=ctk.CTkFont(family="Consolas", size=12),
        )
        self.aes_key_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))

        ctk.CTkButton(
            key_row,
            text="Generate Key",
            width=130,
            fg_color="gray30",
            hover_color="gray40",
            command=self.generate_random_passphrase,
        ).pack(side="right")

        ctk.CTkLabel(
            tab,
            text="RSA Public Key (Used to lock the AES key securely):",
            font=ctk.CTkFont(weight="bold"),
        ).pack(anchor="w", padx=12, pady=(4, 4))

        pub_row = ctk.CTkFrame(tab, fg_color="transparent")
        pub_row.pack(fill="x", padx=12, pady=(0, 16))

        self.pub_key_entry = ctk.CTkEntry(pub_row)
        self.pub_key_entry.insert(0, self.public_key_path)
        self.pub_key_entry.configure(state="readonly")
        self.pub_key_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))

        ctk.CTkButton(
            pub_row,
            text="Select Public Key",
            width=130,
            fg_color="gray30",
            hover_color="gray40",
            command=self.select_public_key,
        ).pack(side="right")

        ctk.CTkButton(
            tab,
            text="Encrypt File & Generate .sguard Package",
            height=42,
            font=ctk.CTkFont(size=14, weight="bold"),
            fg_color="#059669",
            hover_color="#047857",
            command=self.encrypt_file,
        ).pack(fill="x", padx=12, pady=(4, 8))

    def _build_decrypt_tab(self):
        tab = self.tab_decrypt

        ctk.CTkLabel(
            tab, text="Encrypted Package (.sguard):", font=ctk.CTkFont(weight="bold")
        ).pack(anchor="w", padx=12, pady=(8, 4))

        file_row = ctk.CTkFrame(tab, fg_color="transparent")
        file_row.pack(fill="x", padx=12, pady=(0, 10))

        self.dec_file_entry = ctk.CTkEntry(
            file_row, placeholder_text="Select a .sguard file...", state="readonly"
        )
        self.dec_file_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))

        ctk.CTkButton(
            file_row, text="Browse .sguard", width=130, command=self.select_decrypt_file
        ).pack(side="right")

        ctk.CTkLabel(
            tab,
            text="RSA Private Key (Required to unlock the encrypted AES key):",
            font=ctk.CTkFont(weight="bold"),
        ).pack(anchor="w", padx=12, pady=(4, 4))

        priv_row = ctk.CTkFrame(tab, fg_color="transparent")
        priv_row.pack(fill="x", padx=12, pady=(0, 14))

        self.priv_key_entry = ctk.CTkEntry(priv_row)
        self.priv_key_entry.insert(0, self.private_key_path)
        self.priv_key_entry.configure(state="readonly")
        self.priv_key_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))

        ctk.CTkButton(
            priv_row,
            text="Select Private Key",
            width=130,
            fg_color="gray30",
            hover_color="gray40",
            command=self.select_private_key,
        ).pack(side="right")

        self.integrity_banner = ctk.CTkFrame(tab, corner_radius=8, fg_color="gray20")
        self.integrity_banner.pack(fill="x", padx=12, pady=(4, 16))

        self.integrity_label = ctk.CTkLabel(
            self.integrity_banner,
            text="Integrity Status: Waiting for file verification...",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="gray75",
        )
        self.integrity_label.pack(pady=10)

        ctk.CTkButton(
            tab,
            text="Decrypt & Verify Integrity (SHA-256)",
            height=42,
            font=ctk.CTkFont(size=14, weight="bold"),
            fg_color="#d97706",
            hover_color="#b45309",
            command=self.decrypt_file,
        ).pack(fill="x", padx=12, pady=(4, 8))

    def _build_keys_tab(self):
        tab = self.tab_keys

        top_bar = ctk.CTkFrame(tab, fg_color="transparent")
        top_bar.pack(fill="x", padx=12, pady=(8, 8))

        self.key_status_label = ctk.CTkLabel(
            top_bar,
            text="RSA-2048 Key Pair Status: Checking...",
            font=ctk.CTkFont(size=13, weight="bold"),
        )
        self.key_status_label.pack(side="left")

        ctk.CTkButton(
            top_bar,
            text="Regenerate RSA-2048 Keys",
            fg_color="#dc2626",
            hover_color="#b91c1c",
            width=190,
            command=self.regenerate_rsa_keys,
        ).pack(side="right")

        self.fingerprint_label = ctk.CTkLabel(
            tab,
            text="Public Key Fingerprint (SHA-256): --",
            font=ctk.CTkFont(family="Consolas", size=11),
            text_color="#38bdf8",
        )
        self.fingerprint_label.pack(anchor="w", padx=12, pady=(0, 8))

        ctk.CTkLabel(
            tab,
            text="Local Public Key Preview (Share public_key.pem with senders):",
            font=ctk.CTkFont(size=12, weight="bold"),
        ).pack(anchor="w", padx=12, pady=(2, 4))

        self.pub_preview_box = ctk.CTkTextbox(
            tab, height=150, font=ctk.CTkFont(family="Consolas", size=11)
        )
        self.pub_preview_box.pack(fill="both", expand=True, padx=12, pady=(0, 8))
        self.pub_preview_box.configure(state="disabled")

    def _toggle_theme(self):
        mode = self.theme_switch.get()
        ctk.set_appearance_mode(mode)
        self.theme_switch.configure(text="Dark Mode" if mode == "dark" else "Light Mode")

    def _set_readonly_entry(self, entry, text):
        entry.configure(state="normal")
        entry.delete(0, "end")
        entry.insert(0, text)
        entry.configure(state="readonly")

    def _set_integrity_status(self, text, bg_color, text_color="white"):
        self.integrity_banner.configure(fg_color=bg_color)
        self.integrity_label.configure(text=text, text_color=text_color)

    def log(self, message, tag="info"):
        self.log_box.configure(state="normal")
        self.log_box.insert("end", message + "\n", tag)
        self.log_box.see("end")
        self.log_box.configure(state="disabled")
        self.update_idletasks()

    def clear_log(self):
        self.log_box.configure(state="normal")
        self.log_box.delete("1.0", "end")
        self.log_box.configure(state="disabled")

    def select_encrypt_file(self):
        path = filedialog.askopenfilename(
            title="Select a file to encrypt",
            filetypes=[
                ("Supported Files", "*.pdf *.png *.jpg *.jpeg *.txt"),
                ("All Files", "*.*"),
            ],
        )
        if path:
            self.encrypt_file_path = path
            self._set_readonly_entry(self.enc_file_entry, path)
            self.log(f"[FILE] Selected for encryption: {os.path.basename(path)}", "info")

    def select_decrypt_file(self):
        path = filedialog.askopenfilename(
            title="Select an encrypted .sguard file",
            filetypes=[("ShareGuard Files", "*.sguard"), ("All Files", "*.*")],
        )
        if path:
            self.decrypt_file_path = path
            self._set_readonly_entry(self.dec_file_entry, path)
            self._set_integrity_status(
                "Integrity Status: Ready to verify & decrypt", "gray20", "gray75"
            )
            self.log(f"[FILE] Selected for decryption: {os.path.basename(path)}", "info")

    def select_public_key(self):
        path = filedialog.askopenfilename(
            title="Select Recipient RSA Public Key (.pem)",
            filetypes=[("PEM Key Files", "*.pem"), ("All Files", "*.*")],
        )
        if path:
            self.public_key_path = path
            self._set_readonly_entry(self.pub_key_entry, path)
            self.log(f"[RSA] Active Public Key set to: {path}", "step")

    def select_private_key(self):
        path = filedialog.askopenfilename(
            title="Select RSA Private Key (.pem)",
            filetypes=[("PEM Key Files", "*.pem"), ("All Files", "*.*")],
        )
        if path:
            self.private_key_path = path
            self._set_readonly_entry(self.priv_key_entry, path)
            self.log(f"[RSA] Active Private Key set to: {path}", "step")

    def generate_random_passphrase(self):
        random_key = base64.urlsafe_b64encode(os.urandom(24)).decode("utf-8")
        self.aes_key_entry.delete(0, "end")
        self.aes_key_entry.insert(0, random_key)

    def _ensure_rsa_keys(self):
        if not (os.path.exists(DEFAULT_PUBLIC_KEY) and os.path.exists(DEFAULT_PRIVATE_KEY)):
            self._create_rsa_keypair()
            self.log(
                "[INIT] Generated default RSA-2048 key pair (public_key.pem & private_key.pem).",
                "step",
            )
        else:
            self.log("[INIT] Loaded existing RSA-2048 key pair successfully.", "info")

    def _create_rsa_keypair(self):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key = private_key.public_key()

        with open(DEFAULT_PRIVATE_KEY, "wb") as f:
            f.write(
                private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption(),
                )
            )

        with open(DEFAULT_PUBLIC_KEY, "wb") as f:
            f.write(
                public_key.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            )

    def _refresh_key_info(self):
        if os.path.exists(DEFAULT_PUBLIC_KEY) and os.path.exists(DEFAULT_PRIVATE_KEY):
            with open(DEFAULT_PUBLIC_KEY, "rb") as f:
                pub_bytes = f.read()
            fp = hashlib.sha256(pub_bytes).hexdigest().upper()
            formatted_fp = ":".join(fp[i : i + 4] for i in range(0, 32, 4))

            self.key_status_label.configure(
                text="RSA-2048 Key Pair Status: Active (Local)", text_color="#4ade80"
            )
            self.fingerprint_label.configure(
                text=f"Public Key Fingerprint (SHA-256): {formatted_fp}..."
            )

            self.pub_preview_box.configure(state="normal")
            self.pub_preview_box.delete("1.0", "end")
            self.pub_preview_box.insert("1.0", pub_bytes.decode("utf-8"))
            self.pub_preview_box.configure(state="disabled")
        else:
            self.key_status_label.configure(
                text="RSA-2048 Key Pair Status: Missing", text_color="#f87171"
            )

    def regenerate_rsa_keys(self):
        confirm = messagebox.askyesno(
            "Regenerate RSA Keys",
            "Generating a new RSA-2048 key pair will overwrite local keys.\n"
            "Files encrypted with the old public key will no longer decrypt.\n\nContinue?",
        )
        if confirm:
            self._create_rsa_keypair()
            self.public_key_path = DEFAULT_PUBLIC_KEY
            self.private_key_path = DEFAULT_PRIVATE_KEY
            self._set_readonly_entry(self.pub_key_entry, DEFAULT_PUBLIC_KEY)
            self._set_readonly_entry(self.priv_key_entry, DEFAULT_PRIVATE_KEY)
            self._refresh_key_info()
            self.log("[RSA] Regenerated RSA-2048 key pair successfully.", "success")

    def encrypt_file(self):
        if not self.encrypt_file_path or not os.path.exists(self.encrypt_file_path):
            messagebox.showwarning("No File Selected", "Please select a file to encrypt.")
            return

        if not os.path.exists(self.public_key_path):
            messagebox.showerror("Missing Key", f"Public key not found:\n{self.public_key_path}")
            return

        self.clear_log()
        self.log("========== STARTING HYBRID ENCRYPTION ==========", "step")

        try:
            with open(self.encrypt_file_path, "rb") as f:
                plaintext = f.read()

            original_sha256 = hashlib.sha256(plaintext).hexdigest()
            self.log(f"[Step 1] Read file ({len(plaintext):,} bytes).", "step")
            self.log(f"         Original SHA-256:   {original_sha256}", "info")

            user_passphrase = self.aes_key_entry.get().strip()
            iv = os.urandom(16)

            if user_passphrase:
                salt = os.urandom(16)
                kdf = PBKDF2HMAC(
                    algorithm=hashes.SHA256(),
                    length=32,
                    salt=salt,
                    iterations=100_000,
                )
                aes_key = kdf.derive(user_passphrase.encode("utf-8"))
                self.log(
                    "[Step 2] Derived 256-bit AES key from passphrase (PBKDF2-HMAC-SHA256).",
                    "step",
                )
            else:
                aes_key = os.urandom(32)
                self.log("[Step 2] Generated random 256-bit AES session key.", "step")

            self.log(f"         AES Key (Preview):  {aes_key.hex()[:24]}...", "info")
            self.log(f"         Random IV (Hex):    {iv.hex()}", "info")

            padder = sym_padding.PKCS7(128).padder()
            padded_data = padder.update(plaintext) + padder.finalize()

            cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
            encryptor = cipher.encryptor()
            ciphertext = encryptor.update(padded_data) + encryptor.finalize()
            ciphertext_sha256 = hashlib.sha256(ciphertext).hexdigest()

            self.log(
                f"[Step 3] Encrypted payload using AES-256-CBC ({len(ciphertext):,} bytes).",
                "step",
            )
            self.log(f"         Ciphertext Preview: {ciphertext.hex()[:32]}...", "info")

            with open(self.public_key_path, "rb") as f:
                public_key = serialization.load_pem_public_key(f.read())

            encrypted_aes_key = public_key.encrypt(
                aes_key,
                asym_padding.OAEP(
                    mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
            self.log(
                f"[Step 4] Locked 32-byte AES key with RSA-2048 Public Key ({os.path.basename(self.public_key_path)}).",
                "step",
            )
            self.log(
                f"         Encrypted AES Key:  {encrypted_aes_key.hex()[:32]}...",
                "info",
            )

            package = {
                "original_filename": os.path.basename(self.encrypt_file_path),
                "iv": base64.b64encode(iv).decode("utf-8"),
                "encrypted_aes_key": base64.b64encode(encrypted_aes_key).decode("utf-8"),
                "original_sha256": original_sha256,
                "ciphertext_sha256": ciphertext_sha256,
                "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
            }

            output_path = self.encrypt_file_path + ".sguard"
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(package, f, indent=2)

            self.log(f"[Step 5] Saved encrypted container: {output_path}", "success")
            self.log("========== ENCRYPTION COMPLETED SUCCESSFULLY ==========", "success")
            messagebox.showinfo(
                "Encryption Complete",
                f"File encrypted successfully!\nOutput: {os.path.basename(output_path)}",
            )

        except Exception as e:
            self.log(f"[ERROR] Encryption failed: {str(e)}", "error")
            messagebox.showerror("Encryption Error", str(e))

    def decrypt_file(self):
        if not self.decrypt_file_path or not os.path.exists(self.decrypt_file_path):
            messagebox.showwarning("No File Selected", "Please select a .sguard file to decrypt.")
            return

        if not os.path.exists(self.private_key_path):
            messagebox.showerror("Missing Key", f"Private key not found:\n{self.private_key_path}")
            return

        self.clear_log()
        self.log("========== STARTING DECRYPTION & INTEGRITY CHECK ==========", "step")

        try:
            try:
                with open(self.decrypt_file_path, "r", encoding="utf-8") as f:
                    package = json.load(f)
                iv = base64.b64decode(package["iv"])
                encrypted_aes_key = base64.b64decode(package["encrypted_aes_key"])
                ciphertext = base64.b64decode(package["ciphertext"])
                stored_orig_hash = package["original_sha256"]
                stored_ct_hash = package["ciphertext_sha256"]
                original_name = package["original_filename"]
            except Exception:
                self._set_integrity_status(
                    "TAMPERING DETECTED — Corrupted package structure!", "#991b1b"
                )
                self.log("[ALERT] Package structure is corrupted or tampered!", "error")
                messagebox.showerror(
                    "Security Alert",
                    "Tampering Detected! The .sguard file structure is corrupted or altered.",
                )
                return

            self.log(f"[Step 1] Loaded container for original file: {original_name}", "step")

            current_ct_hash = hashlib.sha256(ciphertext).hexdigest()
            self.log("[Step 2] Verifying ciphertext integrity (SHA-256):", "step")
            self.log(f"         Expected Hash: {stored_ct_hash}", "info")
            self.log(f"         Actual Hash:   {current_ct_hash}", "info")

            if current_ct_hash != stored_ct_hash:
                self._set_integrity_status(
                    "TAMPERING DETECTED — Ciphertext SHA-256 mismatch!", "#991b1b"
                )
                self.log(
                    "[ALERT] Hash mismatch! File was modified after encryption. Aborting.",
                    "error",
                )
                messagebox.showerror(
                    "Security Alert — Tampering Detected",
                    "This file was modified after encryption!\nSHA-256 checksum mismatch. Decryption aborted.",
                )
                return

            with open(self.private_key_path, "rb") as f:
                private_key = serialization.load_pem_private_key(f.read(), password=None)

            try:
                aes_key = private_key.decrypt(
                    encrypted_aes_key,
                    asym_padding.OAEP(
                        mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None,
                    ),
                )
            except Exception:
                self._set_integrity_status(
                    "DECRYPTION FAILED — RSA Private Key mismatch!", "#9a3412"
                )
                self.log(
                    "[ERROR] Could not unlock AES key. Wrong RSA Private Key or modified key block.",
                    "error",
                )
                messagebox.showerror(
                    "RSA Key Mismatch",
                    "Failed to decrypt the AES key using the selected RSA Private Key.",
                )
                return

            self.log("[Step 3] Unlocked 256-bit AES key using RSA-2048 Private Key.", "step")

            cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
            decryptor = cipher.decryptor()
            padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

            unpadder = sym_padding.PKCS7(128).unpadder()
            plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()
            self.log("[Step 4] Decrypted payload using AES-256-CBC.", "step")

            decrypted_sha256 = hashlib.sha256(plaintext).hexdigest()
            self.log("[Step 5] Verifying restored file SHA-256:", "step")
            self.log(f"         Original SHA-256:  {stored_orig_hash}", "info")
            self.log(f"         Restored SHA-256:  {decrypted_sha256}", "info")

            if decrypted_sha256 != stored_orig_hash:
                self._set_integrity_status(
                    "TAMPERING DETECTED — Restored file hash mismatch!", "#991b1b"
                )
                self.log("[ALERT] Restored file hash does not match original!", "error")
                messagebox.showerror(
                    "Integrity Failure",
                    "Restored file hash does not match the original SHA-256 digest.",
                )
                return

            self._set_integrity_status(
                "INTEGRITY VERIFIED (100%) — File is authentic and unmodified", "#065f46"
            )
            self.log("[VERIFIED] Integrity verified 100%.", "success")

            save_path = filedialog.asksaveasfilename(
                title="Save Restored File",
                initialfile=f"restored_{original_name}",
            )
            if save_path:
                with open(save_path, "wb") as f:
                    f.write(plaintext)
                self.log(f"[DONE] Saved restored file to: {save_path}", "success")
                messagebox.showinfo(
                    "Decryption Successful",
                    "File decrypted and verified with 100% integrity!",
                )

        except Exception as e:
            self._set_integrity_status("DECRYPTION ERROR — File may be tampered", "#991b1b")
            self.log(f"[ERROR] Decryption failed: {str(e)}", "error")
            messagebox.showerror("Decryption Error", str(e))


if __name__ == "__main__":
    app = ShareGuardApp()
    app.mainloop()