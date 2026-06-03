"""
Classical Cipher Implementations - Fully Verified
Vigenere | Playfair | Hill (2x2 and 3x3)
"""

import string

# ═══════════════════════════════════════════════════════════════════════════════
#  VIGENÈRE CIPHER
#  - Each letter shifted by corresponding key letter (A=0, B=1, … Z=25)
#  - Non-alphabetic characters are passed through unchanged
#  - Key cycles over alphabet positions only (non-alpha chars don't advance key)
# ═══════════════════════════════════════════════════════════════════════════════

def vigenere_encrypt(plaintext: str, key: str) -> str:
    """
    Encrypt plaintext using Vigenere cipher.
    Non-alpha chars preserved. Key must be alphabetic.
    Example: vigenere_encrypt('ATTACKATDAWN', 'LEMON') → 'LXFOPVEFRNHR'
    """
    key = ''.join(c for c in key.upper() if c.isalpha())
    if not key:
        raise ValueError("Key must contain at least one letter.")
    result = []
    key_idx = 0
    for ch in plaintext.upper():
        if ch.isalpha():
            shift = ord(key[key_idx % len(key)]) - ord('A')
            encrypted = chr((ord(ch) - ord('A') + shift) % 26 + ord('A'))
            result.append(encrypted)
            key_idx += 1
        else:
            result.append(ch)
    return ''.join(result)


def vigenere_decrypt(ciphertext: str, key: str) -> str:
    """
    Decrypt Vigenere ciphertext.
    Example: vigenere_decrypt('LXFOPVEFRNHR', 'LEMON') → 'ATTACKATDAWN'
    """
    key = ''.join(c for c in key.upper() if c.isalpha())
    if not key:
        raise ValueError("Key must contain at least one letter.")
    result = []
    key_idx = 0
    for ch in ciphertext.upper():
        if ch.isalpha():
            shift = ord(key[key_idx % len(key)]) - ord('A')
            decrypted = chr((ord(ch) - ord('A') - shift) % 26 + ord('A'))
            result.append(decrypted)
            key_idx += 1
        else:
            result.append(ch)
    return ''.join(result)


# ═══════════════════════════════════════════════════════════════════════════════
#  PLAYFAIR CIPHER
#  Rules:
#  1. J is treated as I (J→I substitution in both key and plaintext)
#  2. Prepare digrams: remove non-alpha, insert X between repeated pair letters
#  3. Pad with X at end if odd length
#  4. Same row   → each shifts RIGHT  (wraps around)
#  5. Same col   → each shifts DOWN   (wraps around)
#  6. Rectangle  → swap columns (row stays same)
# ═══════════════════════════════════════════════════════════════════════════════

def _build_playfair_table(key: str) -> list:
    """Build 5×5 Playfair key table. J is merged with I."""
    key = ''.join(c for c in key.upper() if c.isalpha()).replace('J', 'I')
    seen = []
    alphabet = 'ABCDEFGHIKLMNOPQRSTUVWXYZ'  # no J
    for ch in key + alphabet:
        if ch not in seen:
            seen.append(ch)
    return [seen[i:i+5] for i in range(0, 25, 5)]


def _playfair_pos(table: list, ch: str) -> tuple:
    """Return (row, col) of character in Playfair table."""
    for r, row in enumerate(table):
        for c, cell in enumerate(row):
            if cell == ch:
                return r, c
    raise ValueError(f"Character '{ch}' not found in Playfair table.")


def _prepare_plaintext(text: str) -> str:
    """
    Prepare text for Playfair:
    1. Uppercase and keep only alpha
    2. Replace J with I
    3. Insert X between repeated letters in a digram
    4. Pad with X if odd length
    """
    text = ''.join(c for c in text.upper() if c.isalpha()).replace('J', 'I')
    prepared = []
    i = 0
    while i < len(text):
        a = text[i]
        if i + 1 < len(text):
            b = text[i + 1]
            if a == b:
                prepared.append(a)
                prepared.append('X')
                i += 1          # only consumed 'a'; 'b' processed next iteration
            else:
                prepared.append(a)
                prepared.append(b)
                i += 2
        else:
            prepared.append(a)
            prepared.append('X')  # pad last single letter
            i += 1
    return ''.join(prepared)


def playfair_encrypt(plaintext: str, key: str) -> str:
    """
    Encrypt using Playfair cipher.
    Note: J→I substitution applied. Decrypted text may contain X padding.
    """
    table = _build_playfair_table(key)
    prepared = _prepare_plaintext(plaintext)
    result = []
    for i in range(0, len(prepared), 2):
        a, b = prepared[i], prepared[i + 1]
        ra, ca = _playfair_pos(table, a)
        rb, cb = _playfair_pos(table, b)
        if ra == rb:                        # Same row → shift right
            result += [table[ra][(ca + 1) % 5], table[rb][(cb + 1) % 5]]
        elif ca == cb:                      # Same col → shift down
            result += [table[(ra + 1) % 5][ca], table[(rb + 1) % 5][cb]]
        else:                               # Rectangle → swap columns
            result += [table[ra][cb], table[rb][ca]]
    return ''.join(result)


def playfair_decrypt(ciphertext: str, key: str) -> str:
    """
    Decrypt Playfair ciphertext.
    Input must be even-length alpha string (output of playfair_encrypt).
    """
    table = _build_playfair_table(key)
    text = ''.join(c for c in ciphertext.upper() if c.isalpha())
    if len(text) % 2 != 0:
        raise ValueError("Playfair ciphertext length must be even.")
    result = []
    for i in range(0, len(text), 2):
        a, b = text[i], text[i + 1]
        ra, ca = _playfair_pos(table, a)
        rb, cb = _playfair_pos(table, b)
        if ra == rb:                        # Same row → shift left
            result += [table[ra][(ca - 1) % 5], table[rb][(cb - 1) % 5]]
        elif ca == cb:                      # Same col → shift up
            result += [table[(ra - 1) % 5][ca], table[(rb - 1) % 5][cb]]
        else:                               # Rectangle → swap columns
            result += [table[ra][cb], table[rb][ca]]
    return ''.join(result)


def playfair_show_table(key: str) -> list:
    """Return the 5×5 key table for display."""
    return _build_playfair_table(key)


# ═══════════════════════════════════════════════════════════════════════════════
#  HILL CIPHER
#  - Encrypts n-letter blocks using matrix multiplication mod 26
#  - Key is an n×n matrix of integers (must be invertible mod 26)
#  - det(key) must be coprime with 26 (i.e., gcd(det, 26) == 1)
#  - Supported sizes: 2×2 and 3×3
# ═══════════════════════════════════════════════════════════════════════════════

def _gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return a


def _mod_inverse(a: int, m: int) -> int:
    """Extended Euclidean algorithm: find x such that a*x ≡ 1 (mod m)."""
    a = a % m
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    raise ValueError(f"No modular inverse for {a} mod {m} — matrix not invertible mod 26.")


def _det2(m) -> int:
    """Integer determinant of 2×2 matrix."""
    return int(m[0][0]) * int(m[1][1]) - int(m[0][1]) * int(m[1][0])


def _det3(m) -> int:
    """Integer determinant of 3×3 matrix."""
    return (int(m[0][0]) * (int(m[1][1])*int(m[2][2]) - int(m[1][2])*int(m[2][1]))
          - int(m[0][1]) * (int(m[1][0])*int(m[2][2]) - int(m[1][2])*int(m[2][0]))
          + int(m[0][2]) * (int(m[1][0])*int(m[2][1]) - int(m[1][1])*int(m[2][0])))


def _adjugate2(m) -> list:
    """Adjugate (classical adjoint) of 2×2 matrix."""
    return [[int(m[1][1]), -int(m[0][1])],
            [-int(m[1][0]),  int(m[0][0])]]


def _adjugate3(m) -> list:
    """Adjugate of 3×3 matrix (cofactor matrix transposed)."""
    def cofactor(r, c):
        rows = [m[i] for i in range(3) if i != r]
        cols = [j for j in range(3) if j != c]
        minor = int(rows[0][cols[0]]) * int(rows[1][cols[1]]) - int(rows[0][cols[1]]) * int(rows[1][cols[0]])
        return ((-1) ** (r + c)) * minor
    adj = [[0]*3 for _ in range(3)]
    for r in range(3):
        for c in range(3):
            adj[c][r] = cofactor(r, c)   # transpose: adj[col][row] = cofactor[row][col]
    return adj


def _inverse_key(key: list, n: int) -> list:
    """Compute modular inverse of key matrix (list of lists of ints)."""
    if n == 2:
        det = _det2(key) % 26
        det_inv = _mod_inverse(det, 26)
        adj = _adjugate2(key)
    elif n == 3:
        det = _det3(key) % 26
        det_inv = _mod_inverse(det, 26)
        adj = _adjugate3(key)
    else:
        raise ValueError("Only 2×2 and 3×3 Hill keys are supported.")
    inv = [[(det_inv * adj[r][c]) % 26 for c in range(n)] for r in range(n)]
    return inv


def _mat_vec_mod26(matrix: list, vec: list) -> list:
    """Multiply matrix by column vector, all mod 26."""
    n = len(matrix)
    return [sum(int(matrix[r][c]) * vec[c] for c in range(n)) % 26 for r in range(n)]


def validate_hill_key(key: list) -> tuple:
    """
    Validate Hill key matrix.
    Returns (is_valid: bool, message: str).
    """
    n = len(key)
    if n == 2:
        det = _det2(key) % 26
    elif n == 3:
        det = _det3(key) % 26
    else:
        return False, "Only 2×2 and 3×3 matrices supported."
    if _gcd(det, 26) != 1:
        return False, f"det = {det} mod 26 is not coprime with 26. Choose a different key."
    return True, f"Valid key. det ≡ {det} (mod 26), inverse det ≡ {_mod_inverse(det, 26)} (mod 26)."


def hill_encrypt(plaintext: str, key: list) -> str:
    """
    Encrypt plaintext using Hill cipher.
    key: list of lists of ints (2×2 or 3×3).
    Text is padded with X to fill the last block if needed.
    Example (2×2 key [[3,3],[2,5]]): hill_encrypt('HELP', ...) → 'HIAT'
    """
    n = len(key)
    valid, msg = validate_hill_key(key)
    if not valid:
        raise ValueError(f"Invalid Hill key: {msg}")
    text = ''.join(c for c in plaintext.upper() if c.isalpha())
    while len(text) % n != 0:
        text += 'X'
    nums = [ord(c) - ord('A') for c in text]
    result = []
    for i in range(0, len(nums), n):
        block = nums[i:i+n]
        enc = _mat_vec_mod26(key, block)
        result.extend([chr(v + ord('A')) for v in enc])
    return ''.join(result)


def hill_decrypt(ciphertext: str, key: list) -> str:
    """
    Decrypt Hill ciphertext using the inverse key matrix.
    """
    n = len(key)
    valid, msg = validate_hill_key(key)
    if not valid:
        raise ValueError(f"Invalid Hill key: {msg}")
    inv = _inverse_key(key, n)
    return hill_encrypt(ciphertext, inv)   # encrypt with inverse key = decrypt


# ───────────────────────────────────────────────────────────────────────────────
# Default keys (textbook-standard, known to be invertible mod 26)
# ───────────────────────────────────────────────────────────────────────────────

# 2×2 default  (det = 15-6 = 9, gcd(9,26)=1  ✓)
HILL_KEY_2x2 = [[3, 3],
                [2, 5]]

# 3×3 default  (det = 441 ≡ 25 mod 26, gcd(25,26)=1  ✓)
HILL_KEY_3x3 = [[6, 24, 1],
                [13, 16, 10],
                [20, 17, 15]]
