"""Steganography: LSB, DCT-demo, Unicode homoglyphs"""
from PIL import Image
import numpy as np
import io

DELIMITER = "$$END$$"

# ── LSB ──────────────────────────────────────────────────────────────────────

def lsb_encode(image: Image.Image, message: str) -> Image.Image:
    img = image.convert("RGB")
    arr = np.array(img, dtype=np.uint8)
    bits = ''.join(f'{b:08b}' for b in (message + DELIMITER).encode('utf-8'))
    flat = arr.flatten()
    if len(bits) > len(flat):
        raise ValueError(f"Image too small ({len(flat)} px) for message ({len(bits)} bits).")
    for i, bit in enumerate(bits):
        flat[i] = (flat[i] & 0xFE) | int(bit)
    return Image.fromarray(flat.reshape(arr.shape).astype(np.uint8))

def lsb_decode(image: Image.Image) -> str:
    arr = np.array(image.convert("RGB"))
    bits = ''.join(str(int(p) & 1) for p in arr.flatten())
    chars = []
    for i in range(0, len(bits) - 7, 8):
        chars.append(chr(int(bits[i:i+8], 2)))
        if ''.join(chars).endswith(DELIMITER):
            return ''.join(chars)[:-len(DELIMITER)]
    return ''.join(chars)

def lsb_capacity(image: Image.Image) -> int:
    arr = np.array(image.convert("RGB"))
    return (arr.size - len(DELIMITER) * 8) // 8

def calculate_psnr(orig: Image.Image, stego: Image.Image) -> float:
    a = np.array(orig.convert("RGB"), dtype=float)
    b = np.array(stego.convert("RGB"), dtype=float)
    mse = np.mean((a - b) ** 2)
    return 20 * np.log10(255.0 / np.sqrt(mse)) if mse > 0 else float('inf')

def detectability_score(psnr: float) -> dict:
    if psnr == float('inf'):    return {"psnr": "∞",    "label": "No change (empty)", "color": "green"}
    if psnr >= 50:              return {"psnr": round(psnr,2), "label": "Imperceptible ✓", "color": "green"}
    if psnr >= 40:              return {"psnr": round(psnr,2), "label": "Very low detectability", "color": "lightgreen"}
    if psnr >= 30:              return {"psnr": round(psnr,2), "label": "Moderate – use caution", "color": "orange"}
    return {"psnr": round(psnr,2), "label": "Highly detectable !", "color": "red"}

# ── DCT DEMO ─────────────────────────────────────────────────────────────────

def dct_encode_demo(image: Image.Image, message: str):
    from scipy.fft import dct, idct
    def dct2(b): return dct(dct(b.T, norm='ortho').T, norm='ortho')
    def idct2(b): return idct(idct(b.T, norm='ortho').T, norm='ortho')

    arr = np.array(image.convert("L"), dtype=float)
    h, w = arr.shape
    ph, pw = (8 - h%8)%8, (8 - w%8)%8
    arr_p = np.pad(arr, ((0,ph),(0,pw)), mode='edge')
    AH, AW = arr_p.shape
    bits = ''.join(f'{b:08b}' for b in (message+DELIMITER).encode('utf-8'))
    stego = arr_p.copy()
    bi = 0
    blocks_used = 0
    for row in range(0, AH, 8):
        for col in range(0, AW, 8):
            if bi >= len(bits): break
            blk = arr_p[row:row+8, col:col+8]
            D = dct2(blk)
            coef = D[4][4]
            D[4][4] = abs(coef) if bits[bi]=='1' else -abs(coef) if coef != 0 else -1.0
            stego[row:row+8, col:col+8] = idct2(D)
            bi += 1; blocks_used += 1
    stego = np.clip(stego[:h, :w], 0, 255).astype(np.uint8)
    return Image.fromarray(stego).convert("RGB"), {"bits": bi, "blocks": blocks_used, "total_blocks": (AH//8)*(AW//8)}

def dct_decode_demo(image: Image.Image) -> str:
    from scipy.fft import dct
    def dct2(b): return dct(dct(b.T, norm='ortho').T, norm='ortho')
    arr = np.array(image.convert("L"), dtype=float)
    h, w = arr.shape
    ph, pw = (8 - h%8)%8, (8 - w%8)%8
    arr_p = np.pad(arr, ((0,ph),(0,pw)), mode='edge')
    AH, AW = arr_p.shape
    bits = []
    for row in range(0, AH, 8):
        for col in range(0, AW, 8):
            D = dct2(arr_p[row:row+8, col:col+8])
            bits.append('1' if D[4][4] >= 0 else '0')
    chars = []
    for i in range(0, len(bits)-7, 8):
        val = int(''.join(bits[i:i+8]), 2)
        if val == 0: break
        chars.append(chr(val))
        if ''.join(chars).endswith(DELIMITER):
            return ''.join(chars)[:-len(DELIMITER)]
    return ''.join(chars)

# ── UNICODE TEXT STEGO ────────────────────────────────────────────────────────

HOMOGLYPHS = {'a':'\u0430','c':'\u0441','e':'\u0435','o':'\u043e',
              'p':'\u0440','x':'\u0445','A':'\u0391','B':'\u0392',
              'E':'\u0395','H':'\u0397'}
REV_HOM = {v:k for k,v in HOMOGLYPHS.items()}

def text_stego_encode(cover: str, secret: str):
    bits = ''.join(f'{b:08b}' for b in secret.encode('utf-8')) + '0'*8
    result, bi = list(cover), 0
    for i, ch in enumerate(cover):
        if bi >= len(bits): break
        if ch in HOMOGLYPHS:
            if bits[bi] == '1': result[i] = HOMOGLYPHS[ch]
            bi += 1
    return ''.join(result), bi

def text_stego_decode(stego: str) -> str:
    bits = []
    for ch in stego:
        if ch in REV_HOM: bits.append('1')
        elif ch in HOMOGLYPHS: bits.append('0')
    chars = []
    for i in range(0, len(bits)-7, 8):
        val = int(''.join(bits[i:i+8]), 2)
        if val == 0: break
        chars.append(chr(val))
    return ''.join(chars)

def text_capacity(cover: str) -> int:
    return sum(1 for c in cover if c in HOMOGLYPHS) // 8
