import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from crypto_steg import decrypt_payload, embed_lsb, encrypt_payload, extract_lsb


class WarungCryptoApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("WarungGuard - Kriptografi & Steganografi (AES-256 + LSB)")
        self.geometry("680x500")

        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True, padx=10, pady=10)

        self.tab_encode = ttk.Frame(notebook)
        self.tab_decode = ttk.Frame(notebook)
        notebook.add(self.tab_encode, text="Encode (Enkripsi & Sisip)")
        notebook.add(self.tab_decode, text="Decode (Ekstrak & Dekripsi)")

        self._build_encode_tab()
        self._build_decode_tab()

    def _build_encode_tab(self):
        f = self.tab_encode
        ttk.Label(f, text="Gambar Cover (PNG):").grid(row=0, column=0, sticky="w", pady=5)
        self.cover_var = tk.StringVar()
        ttk.Entry(f, textvariable=self.cover_var, width=52).grid(row=0, column=1, padx=5)
        ttk.Button(f, text="Pilih", command=self._pick_cover).grid(row=0, column=2)

        ttk.Label(f, text="Kunci Rahasia:").grid(row=1, column=0, sticky="w", pady=5)
        self.enc_key_var = tk.StringVar()
        ttk.Entry(f, textvariable=self.enc_key_var, show="*", width=52).grid(row=1, column=1, padx=5, sticky="w")

        ttk.Label(f, text="Data Kasbon / Voucher:").grid(row=2, column=0, sticky="nw", pady=5)
        self.plain_text = tk.Text(f, height=10, width=58)
        self.plain_text.grid(row=2, column=1, columnspan=2, pady=5)

        ttk.Button(f, text="Enkripsi & Simpan Stego PNG", command=self._do_encode).grid(row=3, column=1, pady=10, sticky="w")

    def _build_decode_tab(self):
        f = self.tab_decode
        ttk.Label(f, text="Gambar Stego (PNG):").grid(row=0, column=0, sticky="w", pady=5)
        self.stego_var = tk.StringVar()
        ttk.Entry(f, textvariable=self.stego_var, width=52).grid(row=0, column=1, padx=5)
        ttk.Button(f, text="Pilih", command=self._pick_stego).grid(row=0, column=2)

        ttk.Label(f, text="Kunci Rahasia:").grid(row=1, column=0, sticky="w", pady=5)
        self.dec_key_var = tk.StringVar()
        ttk.Entry(f, textvariable=self.dec_key_var, show="*", width=52).grid(row=1, column=1, padx=5, sticky="w")

        ttk.Button(f, text="Ekstrak & Dekripsi", command=self._do_decode).grid(row=2, column=1, pady=8, sticky="w")

        self.status_var = tk.StringVar(value="Status: Menunggu proses")
        ttk.Label(f, textvariable=self.status_var).grid(row=3, column=0, columnspan=3, sticky="w", pady=4)

        self.result_text = tk.Text(f, height=10, width=58)
        self.result_text.grid(row=4, column=1, columnspan=2, pady=5)

    def _pick_cover(self):
        path = filedialog.askopenfilename(filetypes=[("PNG Images", "*.png")])
        if path:
            self.cover_var.set(path)

    def _pick_stego(self):
        path = filedialog.askopenfilename(filetypes=[("PNG Images", "*.png")])
        if path:
            self.stego_var.set(path)

    def _do_encode(self):
        try:
            cover = self.cover_var.get().strip()
            key = self.enc_key_var.get()
            plaintext = self.plain_text.get("1.0", "end").strip()
            if not cover or not key or not plaintext:
                raise ValueError("Lengkapi gambar cover, kunci rahasia, dan data.")

            out_path = filedialog.asksaveasfilename(defaultextension=".png", filetypes=[("PNG Images", "*.png")])
            if not out_path:
                return

            payload = encrypt_payload(plaintext, key)
            embed_lsb(cover, out_path, payload)
            messagebox.showinfo("Sukses", f"Data tersimpan di:\n{out_path}")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def _do_decode(self):
        try:
            stego = self.stego_var.get().strip()
            key = self.dec_key_var.get()
            if not stego or not key:
                raise ValueError("Pilih gambar stego dan masukkan kunci rahasia.")

            payload = extract_lsb(stego)
            plaintext, valid_hash = decrypt_payload(payload, key)
            self.result_text.delete("1.0", "end")
            self.result_text.insert("1.0", plaintext)
            self.status_var.set(f"Status: Dekripsi OK | Integritas SHA-256: {'VALID' if valid_hash else 'TIDAK VALID'}")
        except Exception as e:
            self.status_var.set("Status: Gagal didekripsi / kunci salah / data rusak")
            messagebox.showerror("Error", str(e))


if __name__ == "__main__":
    WarungCryptoApp().mainloop()
