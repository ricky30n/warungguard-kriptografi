import base64
import hashlib
import os
import struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from PIL import Image
import numpy as np

MAGIC = b"WRG1"  # penanda format payload


def derive_key(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000, dklen=32)


def encrypt_payload(plaintext: str, password: str) -> bytes:
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = derive_key(password, salt)
    aes = AESGCM(key)
    data = plaintext.encode("utf-8")
    ct = aes.encrypt(nonce, data, None)
    sha = hashlib.sha256(data).digest()
    # Format: MAGIC(4) + salt(16) + nonce(12) + sha256(32) + len_ct(4) + ct
    return MAGIC + salt + nonce + sha + struct.pack(">I", len(ct)) + ct


def decrypt_payload(payload: bytes, password: str) -> tuple[str, bool]:
    if len(payload) < 4 + 16 + 12 + 32 + 4 or payload[:4] != MAGIC:
        raise ValueError("Format payload tidak valid atau bukan hasil steganografi aplikasi.")
    offset = 4
    salt = payload[offset:offset + 16]; offset += 16
    nonce = payload[offset:offset + 12]; offset += 12
    sha_expected = payload[offset:offset + 32]; offset += 32
    ct_len = struct.unpack(">I", payload[offset:offset + 4])[0]; offset += 4
    ct = payload[offset:offset + ct_len]

    key = derive_key(password, salt)
    aes = AESGCM(key)
    plaintext_bytes = aes.decrypt(nonce, ct, None)
    sha_actual = hashlib.sha256(plaintext_bytes).digest()
    valid_hash = (sha_expected == sha_actual)
    return plaintext_bytes.decode("utf-8"), valid_hash


def _bytes_to_bits(data: bytes) -> list[int]:
    bits = []
    for b in data:
        for i in range(7, -1, -1):
            bits.append((b >> i) & 1)
    return bits


def _bits_to_bytes(bits: list[int]) -> bytes:
    out = bytearray()
    for i in range(0, len(bits) - (len(bits) % 8), 8):
        val = 0
        for j in range(8):
            val = (val << 1) | bits[i + j]
        out.append(val)
    return bytes(out)


def embed_lsb(cover_path: str, stego_path: str, payload: bytes) -> None:
    img = Image.open(cover_path).convert("RGB")
    arr = np.array(img, dtype=np.uint8)
    flat = arr.flatten()

    frame = struct.pack(">I", len(payload)) + payload
    bits = _bytes_to_bits(frame)
    if len(bits) > len(flat):
        raise ValueError("Ukuran gambar cover terlalu kecil untuk menampung data terenkripsi.")

    for idx, bit in enumerate(bits):
        flat[idx] = (flat[idx] & 0xFE) | bit

    stego_arr = flat.reshape(arr.shape)
    os.makedirs(os.path.dirname(stego_path) or ".", exist_ok=True)
    Image.fromarray(stego_arr, mode="RGB").save(stego_path, format="PNG")


def extract_lsb(stego_path: str) -> bytes:
    img = Image.open(stego_path).convert("RGB")
    flat = np.array(img, dtype=np.uint8).flatten()

    header_bits = [int(flat[i] & 1) for i in range(32)]
    payload_len = struct.unpack(">I", _bits_to_bytes(header_bits))[0]

    total_bits = 32 + payload_len * 8
    if total_bits > len(flat):
        raise ValueError("Panjang data di gambar tidak valid atau file rusak.")

    payload_bits = [int(flat[i] & 1) for i in range(32, total_bits)]
    return _bits_to_bytes(payload_bits)
