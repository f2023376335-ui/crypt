"""Cryptanalysis: frequency analysis, IC, chi-squared, Kasiski"""
import string
from collections import Counter
import numpy as np

ENGLISH_FREQ = {
    'A':8.17,'B':1.49,'C':2.78,'D':4.25,'E':12.70,'F':2.23,'G':2.02,
    'H':6.09,'I':6.97,'J':0.15,'K':0.77,'L':4.03,'M':2.41,'N':6.75,
    'O':7.51,'P':1.93,'Q':0.10,'R':5.99,'S':6.33,'T':9.06,'U':2.76,
    'V':0.98,'W':2.36,'X':0.15,'Y':1.97,'Z':0.07
}

def letter_frequency(text: str) -> dict:
    text = text.upper()
    counts = Counter(c for c in text if c.isalpha())
    total = sum(counts.values()) or 1
    return {l: {"count": counts.get(l,0),
                "percent": round(counts.get(l,0)/total*100,2),
                "expected": ENGLISH_FREQ[l]}
            for l in string.ascii_uppercase}

def index_of_coincidence(text: str) -> float:
    text = ''.join(c for c in text.upper() if c.isalpha())
    n = len(text)
    if n < 2: return 0.0
    counts = Counter(text)
    return sum(f*(f-1) for f in counts.values()) / (n*(n-1))

def chi_squared_english(text: str) -> float:
    text = ''.join(c for c in text.upper() if c.isalpha())
    n = len(text)
    if n == 0: return 0.0
    counts = Counter(text)
    return round(sum((counts.get(l,0) - ENGLISH_FREQ[l]/100*n)**2 / max(ENGLISH_FREQ[l]/100*n, 0.001)
                     for l in string.ascii_uppercase), 2)

def kasiski_key_length(ciphertext: str) -> list:
    text = ''.join(c for c in ciphertext.upper() if c.isalpha())
    dists = []
    for i in range(len(text)-3):
        tri = text[i:i+3]
        for j in range(i+3, len(text)-2):
            if text[j:j+3] == tri:
                dists.append(j-i)
    if not dists: return []
    factor_counts = Counter()
    for d in dists:
        for f in range(2, min(d+1, 20)):
            if d % f == 0:
                factor_counts[f] += 1
    return [k for k,_ in factor_counts.most_common(5)]

def analyze_cipher(plaintext: str, ciphertext: str) -> dict:
    return {
        "plaintext":  {"frequencies": letter_frequency(plaintext),
                       "ic": round(index_of_coincidence(plaintext), 4),
                       "chi2": chi_squared_english(plaintext)},
        "ciphertext": {"frequencies": letter_frequency(ciphertext),
                       "ic": round(index_of_coincidence(ciphertext), 4),
                       "chi2": chi_squared_english(ciphertext)},
        "kasiski": kasiski_key_length(ciphertext)
    }

def image_chi_squared(image_array: np.ndarray) -> float:
    flat = image_array.flatten().astype(int)
    pairs = Counter(int(p) | 1 for p in flat)
    chi2 = 0.0
    for val in range(0, 256, 2):
        n1 = pairs.get(val,0); n2 = pairs.get(val+1,0)
        total = n1+n2
        if total > 0:
            exp = total/2
            chi2 += (n1-exp)**2/exp + (n2-exp)**2/exp
    return round(chi2, 2)
