import math
import numpy as np
from PIL import Image
from crypto_steg import encrypt_payload


def mse_psnr(cover_path: str, stego_path: str) -> tuple[float, float]:
    c = np.array(Image.open(cover_path).convert("RGB"), dtype=np.float64)
    s = np.array(Image.open(stego_path).convert("RGB"), dtype=np.float64)
    mse = float(np.mean((c - s) ** 2))
    psnr = float("inf") if mse == 0 else 10.0 * math.log10((255.0 ** 2) / mse)
    return mse, psnr


def shannon_entropy(data: bytes | np.ndarray) -> float:
    arr = np.frombuffer(data, dtype=np.uint8) if isinstance(data, bytes) else data.flatten().astype(np.uint8)
    counts = np.bincount(arr, minlength=256)
    probs = counts[counts > 0] / arr.size
    return float(-np.sum(probs * np.log2(probs)))


def avalanche_effect_payload(plaintext: str, key1: str, key2: str) -> float:
    p1 = encrypt_payload(plaintext, key1)
    p2 = encrypt_payload(plaintext, key2)
    n = min(len(p1), len(p2))
    diff_bits = sum((p1[i] ^ p2[i]).bit_count() for i in range(n))
    return (diff_bits / (n * 8)) * 100.0


def ber_cer(original: str, recovered: str) -> tuple[float, float]:
    orig_bytes = original.encode("utf-8")
    rec_bytes = recovered.encode("utf-8")
    max_len = max(len(orig_bytes), len(rec_bytes), 1)
    bit_diffs = 0
    for i in range(max_len):
        b1 = orig_bytes[i] if i < len(orig_bytes) else 0
        b2 = rec_bytes[i] if i < len(rec_bytes) else 0
        bit_diffs += (b1 ^ b2).bit_count()
    ber = (bit_diffs / (max_len * 8)) * 100.0

    char_diffs = sum(1 for a, b in zip(original, recovered) if a != b) + abs(len(original) - len(recovered))
    cer = (char_diffs / max(len(original), 1)) * 100.0
    return ber, cer


if __name__ == "__main__":
    cover = "assets/cover_warung.png"
    stego = "output/stego_warung.png"
    mse, psnr = mse_psnr(cover, stego)
    ent_cover = shannon_entropy(np.array(Image.open(cover).convert("RGB")))
    ent_stego = shannon_entropy(np.array(Image.open(stego).convert("RGB")))
    avalanche = avalanche_effect_payload("KASBON-01: 25000", "kunci_warung_A", "kunci_warung_B")
    print(f"MSE: {mse:.6f} | PSNR: {psnr:.2f} dB")
    print(f"Entropy Cover: {ent_cover:.4f} | Entropy Stego: {ent_stego:.4f}")
    print(f"Avalanche Effect (sampel): {avalanche:.2f}%")
