"""
Visual Cryptography & Steganography Toolkit
UMT AI Dept — Information Security Spring 2026 — Category B Tier B
"""
import streamlit as st
import numpy as np
import matplotlib.pyplot as plt
import matplotlib
import io, string
from PIL import Image as PILImage

from ciphers import (
    vigenere_encrypt, vigenere_decrypt,
    playfair_encrypt, playfair_decrypt, playfair_show_table,
    hill_encrypt, hill_decrypt, validate_hill_key,
    HILL_KEY_2x2, HILL_KEY_3x3
)
from steganography import (
    lsb_encode, lsb_decode, lsb_capacity, calculate_psnr, detectability_score,
    dct_encode_demo, dct_decode_demo,
    text_stego_encode, text_stego_decode, text_capacity
)
from cryptanalysis import (
    letter_frequency, index_of_coincidence, chi_squared_english,
    analyze_cipher, kasiski_key_length, image_chi_squared
)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  HELPER FUNCTIONS
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

def show_frequency_chart(analysis: dict):
    letters = list(string.ascii_uppercase)
    pt_pct  = [analysis["plaintext"]["frequencies"][l]["percent"]  for l in letters]
    ct_pct  = [analysis["ciphertext"]["frequencies"][l]["percent"] for l in letters]
    eng_pct = [analysis["plaintext"]["frequencies"][l]["expected"] for l in letters]

    fig, axes = plt.subplots(1, 2, figsize=(14, 3.5), facecolor="#f0f4ff")
    for ax, pct, title, color in [
        (axes[0], pt_pct,  "Plaintext frequency",  "#4f6bff"),
        (axes[1], ct_pct,  "Ciphertext frequency", "#9060e0"),
    ]:
        ax.set_facecolor("#f8f9ff")
        ax.bar(letters, pct, color=color, alpha=0.75, label="Observed")
        ax.plot(letters, eng_pct, color="#8090c0", linestyle="--", linewidth=1.2, label="English baseline")
        ax.set_title(title, color="#2a3060", fontsize=11, fontweight="bold")
        ax.tick_params(colors="#4a5080", labelsize=7)
        for spine in ax.spines.values(): spine.set_color("#c0caee")
        ax.legend(facecolor="#f0f4ff", labelcolor="#2a3060", fontsize=8)
    plt.tight_layout(pad=1.5)
    st.pyplot(fig)
    plt.close()


def show_ic_metrics(analysis: dict):
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Plaintext IC",   f"{analysis['plaintext']['ic']:.4f}")
    c2.metric("Ciphertext IC",  f"{analysis['ciphertext']['ic']:.4f}")
    c3.metric("Plaintext χ²",   analysis['plaintext']['chi2'])
    c4.metric("Ciphertext χ²",  analysis['ciphertext']['chi2'])
    st.caption("IC ≈ 0.065 → English/monoalphabetic  |  IC ≈ 0.038 → polyalphabetic or random")


def result_box(label: str, value: str, note: str = "", copy_key: str = ""):
    """Render a styled result box with optional copy button."""
    st.markdown(f"""
    <div style="background:linear-gradient(135deg,#eef2ff,#f3f0ff);border:1px solid #8fa8ff;
                border-radius:10px;padding:14px 18px;margin:8px 0;
                box-shadow:0 2px 8px rgba(91,106,255,0.10);">
      <div style="color:#5060b0;font-size:0.78rem;margin-bottom:6px;letter-spacing:0.5px;
                  text-transform:uppercase;font-weight:600;">{label}</div>
      <div style="color:#1a1e50;font-size:1.05rem;font-family:monospace;
                  word-break:break-all;">{value}</div>
      {'<div style="color:#7080b8;font-size:0.75rem;margin-top:6px;">'+note+'</div>' if note else ''}
    </div>
    """, unsafe_allow_html=True)
    if copy_key:
        st.code(value, language=None)


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  PAGE CONFIG & STYLES
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

st.set_page_config(page_title="CryptoStego Toolkit", page_icon="🔐", layout="wide")

st.markdown("""
<style>
  /* ── Global background ── */
  .stApp { background: #f5f7ff; }
  section[data-testid="stSidebar"] { background: #eef1ff !important; border-right: 1px solid #c8d0f0; }
  section[data-testid="stSidebar"] * { color: #2a3470 !important; }

  /* ── Header banner ── */
  .header {
    background: linear-gradient(135deg, #dce6ff 0%, #e8ddff 50%, #d8e8ff 100%);
    padding: 22px 28px; border-radius: 14px; text-align: center;
    margin-bottom: 20px;
    border: 1px solid #a8b8f0;
    box-shadow: 0 4px 20px rgba(91,106,255,0.12);
  }
  .header h1 { color: #2a3ec0; font-size: 1.9rem; margin: 0; letter-spacing: 1px; }
  .header p  { color: #5060a0; margin: 6px 0 0; font-size: 0.9rem; }

  /* ── Metric values ── */
  div[data-testid="stMetricValue"] { font-size: 1.1rem; color: #3050c0 !important; }
  div[data-testid="stMetricLabel"] { color: #6070a8 !important; }
  div[data-testid="stMetricDeltaIcon"] { display: none; }

  /* ── Buttons ── */
  .stButton > button[kind="primary"] {
    background: linear-gradient(135deg, #4a5ae0, #6b7aff) !important;
    border: none !important; color: white !important;
    border-radius: 8px !important;
    box-shadow: 0 2px 10px rgba(91,91,255,0.25) !important;
  }
  .stButton > button[kind="primary"]:hover {
    background: linear-gradient(135deg, #3a4ad0, #5b6aff) !important;
  }
  .stButton > button {
    border-color: #a0b0e8 !important;
    color: #3040a0 !important;
    border-radius: 8px !important;
    background: #eef1ff !important;
  }

  /* ── Tabs ── */
  div[data-testid="stTabs"] button {
    color: #6070b0 !important;
    background: transparent !important;
    border-bottom: 2px solid transparent !important;
  }
  div[data-testid="stTabs"] button[aria-selected="true"] {
    color: #3040c0 !important;
    border-bottom: 2px solid #5060e0 !important;
  }

  /* ── Radio, selectbox, text inputs ── */
  .stRadio label, .stSelectbox label, label { color: #3040a0 !important; }
  .stTextInput input, .stTextArea textarea {
    background: #ffffff !important; color: #1a2050 !important;
    border: 1px solid #b0bce8 !important; border-radius: 8px !important;
  }
  .stTextInput input:focus, .stTextArea textarea:focus {
    border-color: #5060e0 !important;
    box-shadow: 0 0 0 2px rgba(80,96,224,0.15) !important;
  }

  /* ── Info / warning / success boxes ── */
  div[data-testid="stInfo"] {
    background: #eaf0ff !important; border-left: 4px solid #6080ff !important;
    color: #2a3880 !important;
  }
  div[data-testid="stWarning"] {
    background: #f0eaff !important; border-left: 4px solid #9060e0 !important;
    color: #3a1880 !important;
  }
  div[data-testid="stSuccess"] {
    background: #e8f0ff !important; border-left: 4px solid #4070e0 !important;
    color: #1a3060 !important;
  }
  div[data-testid="stError"] {
    background: #f0eaff !important; border-left: 4px solid #7040c0 !important;
    color: #2a0860 !important;
  }

  /* ── Expander ── */
  details { background: #f0f3ff !important; border: 1px solid #c0caf0 !important;
            border-radius: 8px !important; }
  summary { color: #4050a0 !important; }

  /* ── Dataframe ── */
  div[data-testid="stDataFrame"] { background: #f8f9ff; border-radius: 8px; }

  /* ── Code blocks ── */
  .stCode { background: #f0f3ff !important; border: 1px solid #c0caf0 !important; }

  /* ── Captions ── */
  .stCaption, small { color: #6070a8 !important; }

  /* ── Sidebar radio active ── */
  div[data-testid="stSidebar"] div[role="radiogroup"] label[data-selected="true"] {
    color: #3040c0 !important; font-weight: 600;
  }

  /* ── Download button ── */
  .stDownloadButton > button {
    background: linear-gradient(135deg, #d8e4ff, #e4d8ff) !important;
    color: #2a3890 !important; border: 1px solid #a0b0e0 !important;
    border-radius: 8px !important;
  }

  /* ── General text ── */
  .stMarkdown, p, li, span { color: #1a2050; }
  h1, h2, h3, h4 { color: #2030a0 !important; }
</style>
""", unsafe_allow_html=True)

st.markdown("""
<div class="header">
  <h1>🔐 Visual Cryptography &amp; Steganography Toolkit</h1>
  <p>UMT AI Department · Information Security Spring 2026 · Category B — Tier B</p>
</div>
""", unsafe_allow_html=True)

# ── SIDEBAR ───────────────────────────────────────────────────────────────────
with st.sidebar:
    st.title("📚 Navigation")
    section = st.radio("Module", [
        "🏠 Home",
        "🔑 Vigenère Cipher",
        "♟️ Playfair Cipher",
        "🧮 Hill Cipher",
        "🖼️ LSB Steganography",
        "🎛️ DCT Steganography",
        "📝 Text Steganography",
        "📊 Cryptanalysis",
    ])
    st.markdown("---")
    st.caption("**Ciphers:** Vigenère · Playfair · Hill\n\n"
               "**Stego:** LSB · DCT · Unicode Homoglyphs\n\n"
               "**Analysis:** Frequency · IC · χ²")

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  HOME
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
if section == "🏠 Home":
    c1, c2, c3 = st.columns(3)
    c1.info("**Classical Ciphers**\nVigenère · Playfair · Hill\nFull encrypt & decrypt")
    c2.info("**Steganography**\nLSB · DCT · Unicode\nHide data in image / text")
    c3.info("**Cryptanalysis**\nFrequency · IC · χ²\nDetectability scoring")

    st.markdown("### 📖 Technique reference")
    st.markdown("""
| Module | Technique | Key concept |
|---|---|---|
| Cipher | Vigenère | Repeating key shifts each letter differently |
| Cipher | Playfair | 5×5 key table, digraph substitution (J=I) |
| Cipher | Hill | Matrix multiplication mod 26 |
| Stego | LSB | Flips last bit of each pixel — lossless images only |
| Stego | DCT | Hides in JPEG frequency coefficients — survives compression |
| Stego | Unicode | Swaps Latin letters for look-alike Cyrillic/Greek chars |
| Analysis | Frequency | Compare letter distribution to English baseline |
| Analysis | IC | ~0.065 = English, ~0.038 = random (encrypted) |
| Analysis | χ² | Higher value = more random = more encrypted |
""")

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  VIGENÈRE CIPHER
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
elif section == "🔑 Vigenère Cipher":
    st.header("🔑 Vigenère Cipher")
    st.markdown("""
**How it works:** Each letter is shifted by the corresponding letter of the key 
(A=0, B=1, … Z=25). The key repeats cyclically. Non-alphabetic characters are 
passed through unchanged.
    """)
    with st.expander("📘 Quick example"):
        st.code("Plaintext : A T T A C K\nKey       : L E M O N L\nShifts    : +11 +4 +12 +14 +13 +11\nCipher    : L X F O P V")

    col1, col2 = st.columns(2)
    with col1:
        text_in = st.text_area("Input text", value="ATTACKATDAWN", height=100, key="vig_text")
        key     = st.text_input("Key (letters only)", value="LEMON", key="vig_key")
    with col2:
        mode    = st.radio("Mode", ["Encrypt", "Decrypt"], horizontal=True, key="vig_mode")
        st.markdown("")
        run     = st.button("▶ Run Vigenère", type="primary", use_container_width=True)

    if run:
        try:
            if not key.replace(" ","").isalpha():
                st.error("Key must contain only letters.")
            else:
                if mode == "Encrypt":
                    out = vigenere_encrypt(text_in, key)
                    label_in, label_out = "Plaintext", "Ciphertext"
                else:
                    out = vigenere_decrypt(text_in, key)
                    label_in, label_out = "Ciphertext", "Plaintext"

                result_box(label_in, text_in)
                result_box(label_out, out,
                           f"Key: {key.upper()} · Cipher: Vigenère · Mode: {mode}")
                st.caption("📋 Copy the result:")
                st.code(out, language=None)

                # Step-by-step table (first 12 chars)
                st.subheader("Step-by-step trace (first 12 alphabetic chars)")
                clean = ''.join(c for c in text_in.upper() if c.isalpha())[:12]
                k_clean = ''.join(c for c in key.upper() if c.isalpha())
                rows = []
                for i, ch in enumerate(clean):
                    kch   = k_clean[i % len(k_clean)]
                    shift = ord(kch) - ord('A')
                    if mode == "Encrypt":
                        res = chr((ord(ch) - ord('A') + shift) % 26 + ord('A'))
                        formula = f"({ord(ch)-65} + {shift}) mod 26 = {(ord(ch)-65+shift)%26}"
                    else:
                        res = chr((ord(ch) - ord('A') - shift) % 26 + ord('A'))
                        formula = f"({ord(ch)-65} - {shift}) mod 26 = {(ord(ch)-65-shift)%26}"
                    rows.append({"Pos": i+1, "Input": ch, "Key": kch,
                                 "Shift": shift, "Formula": formula, "Output": res})
                import pandas as pd
                st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

                st.subheader("📊 Frequency analysis")
                analysis = analyze_cipher(
                    text_in if mode=="Encrypt" else out,
                    out     if mode=="Encrypt" else text_in
                )
                show_frequency_chart(analysis)
                show_ic_metrics(analysis)

        except Exception as e:
            st.error(f"Error: {e}")

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  PLAYFAIR CIPHER
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
elif section == "♟️ Playfair Cipher":
    st.header("♟️ Playfair Cipher")
    st.markdown("""
**How it works:** Build a 5×5 key table. Split text into digrams (pairs). Then:
- Same row → shift each letter **right** (wraps)
- Same column → shift each letter **down** (wraps)
- Rectangle → each letter takes the column of the other

**Note:** J is treated as I. Repeated letters in a pair get X inserted between them.
Decrypted text may contain X padding — this is normal Playfair behavior.
    """)

    col1, col2 = st.columns(2)
    with col1:
        text_in = st.text_area("Input text", value="HIDE THE GOLD IN THE TREE STUMP", height=100, key="pf_text")
        key     = st.text_input("Key (letters only)", value="PLAYFAIR", key="pf_key")
    with col2:
        mode    = st.radio("Mode", ["Encrypt", "Decrypt"], horizontal=True, key="pf_mode")
        run     = st.button("▶ Run Playfair", type="primary", use_container_width=True)

    if key.replace(" ",""):
        st.subheader("🗂️ Key table")
        tbl = playfair_show_table(key)
        tbl_html = "<table style='border-collapse:collapse;font-family:monospace;font-size:1.1rem;'>"
        for row in tbl:
            tbl_html += "<tr>" + "".join(
                f"<td style='border:1px solid #7090f0;padding:8px 14px;"
                f"text-align:center;background:#eef1ff;color:#1a2870;'>{c}</td>"
                for c in row) + "</tr>"
        tbl_html += "</table>"
        st.markdown(tbl_html, unsafe_allow_html=True)

    if run:
        try:
            if mode == "Encrypt":
                out = playfair_encrypt(text_in, key)
                label_in, label_out = "Plaintext", "Ciphertext"
            else:
                out = playfair_decrypt(text_in, key)
                label_in, label_out = "Ciphertext", "Decrypted"

            result_box(label_in, text_in)
            result_box(label_out, out,
                       "J→I substitution applied. Decrypted text may contain X padding chars.")
            st.caption("📋 Copy the result:")
            st.code(out, language=None)

            # Show digrams
            if mode == "Encrypt":
                from ciphers import _prepare_plaintext
                prep = _prepare_plaintext(text_in)
                digrams = [prep[i:i+2] for i in range(0, len(prep), 2)]
                out_digrams = [out[i:i+2] for i in range(0, len(out), 2)]
                st.subheader("Digram-by-digram trace")
                import pandas as pd
                rows = [{"#": i+1, "Input digram": d, "Output digram": e}
                        for i,(d,e) in enumerate(zip(digrams, out_digrams))]
                st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
                result_box("Prepared text (after J→I and X insertion)", prep,
                           f"Original had {len(''.join(c for c in text_in.upper() if c.isalpha()))} alpha chars → prepared: {len(prep)}")

            st.subheader("📊 Frequency analysis")
            pt_text = text_in if mode=="Encrypt" else out
            ct_text = out     if mode=="Encrypt" else text_in
            analysis = analyze_cipher(pt_text, ct_text)
            show_frequency_chart(analysis)
            show_ic_metrics(analysis)

        except Exception as e:
            st.error(f"Error: {e}")

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  HILL CIPHER
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
elif section == "🧮 Hill Cipher":
    st.header("🧮 Hill Cipher")
    st.markdown("""
**How it works:** Letters are converted to numbers (A=0…Z=25). Text is split 
into n-letter blocks. Each block is multiplied by the key matrix mod 26.

**Key requirement:** det(key) must be coprime with 26 — i.e., gcd(det mod 26, 26) = 1.
    """)

    key_choice = st.radio("Key size", ["2×2 (simple)", "3×3 (standard)"], horizontal=True)

    if key_choice == "2×2 (simple)":
        default_key = HILL_KEY_2x2
        n = 2
        st.info("Default 2×2 key: `[[3, 3], [2, 5]]`  —  det = 9, gcd(9, 26) = 1 ✓")
    else:
        default_key = HILL_KEY_3x3
        n = 3
        st.info("Default 3×3 key: `[[6,24,1],[13,16,10],[20,17,15]]`  —  det ≡ 25 mod 26, gcd(25,26)=1 ✓")

    use_custom = st.checkbox("Use custom key matrix")
    key_matrix = default_key

    if use_custom:
        st.markdown("Enter key as comma-separated rows (space between rows):")
        if n == 2:
            raw = st.text_input("Key rows (e.g.  3,3  2,5)", value="3,3  2,5")
        else:
            raw = st.text_input("Key rows (e.g.  6,24,1  13,16,10  20,17,15)", value="6,24,1  13,16,10  20,17,15")
        try:
            rows = raw.strip().split()
            key_matrix = [[int(x) for x in r.split(',')] for r in rows]
            valid, msg = validate_hill_key(key_matrix)
            if valid:
                st.success(f"✓ {msg}")
            else:
                st.error(f"✗ {msg}")
                key_matrix = default_key
        except Exception as e:
            st.error(f"Parse error: {e}")
            key_matrix = default_key

    col1, col2 = st.columns(2)
    with col1:
        text_in = st.text_area("Input text", value="ACT" if n==3 else "HELP", height=100, key="hill_text")
    with col2:
        mode = st.radio("Mode", ["Encrypt", "Decrypt"], horizontal=True, key="hill_mode")
        run  = st.button("▶ Run Hill", type="primary", use_container_width=True)

    # Show key matrix
    st.subheader("Key matrix")
    km_str = "  |  ".join(['  '.join(str(v) for v in row) for row in key_matrix])
    st.code(f"K = [ {km_str} ]  (size {n}×{n})")

    if run:
        try:
            valid, vmsg = validate_hill_key(key_matrix)
            if not valid:
                st.error(vmsg)
            else:
                if mode == "Encrypt":
                    out = hill_encrypt(text_in, key_matrix)
                    label_in, label_out = "Plaintext", "Ciphertext"
                else:
                    out = hill_decrypt(text_in, key_matrix)
                    label_in, label_out = "Ciphertext", "Plaintext"

                result_box(label_in, text_in)
                result_box(label_out, out, f"Block size: {n} · Text padded with X to fill last block")
                st.caption("📋 Copy the result:")
                st.code(out, language=None)

                # Block-by-block trace
                st.subheader(f"Block-by-block trace ({n}-letter blocks)")
                clean = ''.join(c for c in text_in.upper() if c.isalpha())
                while len(clean) % n != 0:
                    clean += 'X'
                out_clean = ''.join(c for c in out.upper() if c.isalpha())

                import pandas as pd
                rows_data = []
                km = key_matrix if mode=="Encrypt" else None
                from ciphers import _inverse_key
                inv_km = _inverse_key(key_matrix, n) if mode=="Decrypt" else None
                used_km = km if mode=="Encrypt" else inv_km

                for i in range(0, len(clean), n):
                    block = clean[i:i+n]
                    nums  = [ord(c)-65 for c in block]
                    result_nums = [(sum(int(used_km[r][c])*nums[c] for c in range(n))) % 26 for r in range(n)]
                    result_chars = ''.join(chr(v+65) for v in result_nums)
                    rows_data.append({
                        "Block #": i//n + 1,
                        "Input block": block,
                        "As numbers": str(nums),
                        "Output numbers": str(result_nums),
                        "Output block": result_chars
                    })
                st.dataframe(pd.DataFrame(rows_data), use_container_width=True, hide_index=True)

                st.subheader("📊 Frequency analysis")
                pt_text = text_in if mode=="Encrypt" else out
                ct_text = out     if mode=="Encrypt" else text_in
                analysis = analyze_cipher(pt_text, ct_text)
                show_frequency_chart(analysis)
                show_ic_metrics(analysis)

        except Exception as e:
            st.error(f"Error: {e}")

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  LSB STEGANOGRAPHY  — BUG FIXED: PIL.Image imported at top of file
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
elif section == "🖼️ LSB Steganography":
    st.header("🖼️ LSB Image Steganography")
    st.info("**Use PNG or BMP only.** JPEG compression destroys LSB bits.")
    tab1, tab2 = st.tabs(["🔒 Encode", "🔓 Decode"])

    with tab1:
        uploaded = st.file_uploader("Upload cover image", type=["png","bmp"], key="lsb_enc")
        message  = st.text_area("Secret message", value="Hello from hidden world!", height=80)
        if uploaded:
            # FIX: use PILImage (imported at top) — no more AttributeError
            img = PILImage.open(uploaded)
            cap = lsb_capacity(img)
            st.caption(f"Capacity: **{cap} chars** · Message: **{len(message)} chars**")
            if len(message) > cap:
                st.error("Message too long for this image.")
            elif st.button("Encode →", type="primary"):
                stego = lsb_encode(img, message)
                psnr  = calculate_psnr(img, stego)
                score = detectability_score(psnr)
                c1, c2 = st.columns(2)
                c1.image(img,   caption="Original")
                c2.image(stego, caption="Stego")
                st.metric("PSNR", f"{score['psnr']} dB", delta=score['label'])
                buf = io.BytesIO()
                stego.save(buf, "PNG")
                st.download_button("⬇️ Download stego image", buf.getvalue(),
                                   "stego.png", "image/png")

    with tab2:
        uploaded2 = st.file_uploader("Upload stego image", type=["png","bmp"], key="lsb_dec")
        if uploaded2:
            stego2 = PILImage.open(uploaded2)
            if st.button("Decode ←", type="primary"):
                msg = lsb_decode(stego2)
                result_box("Hidden message", msg)
                st.caption("📋 Copy the decoded message:")
                st.code(msg, language=None)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  DCT STEGANOGRAPHY
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
elif section == "🎛️ DCT Steganography":
    st.header("🎛️ DCT-Based Steganography")
    st.info("Hides bits in mid-frequency DCT coefficients. Suitable for JPEG-like scenarios.")
    tab1, tab2 = st.tabs(["🔒 Encode","🔓 Decode"])
    with tab1:
        uploaded = st.file_uploader("Upload image", type=["png","bmp","jpg"], key="dct_enc")
        msg = st.text_input("Secret message", value="DCT hidden message")
        if uploaded and st.button("DCT Encode →", type="primary"):
            img = PILImage.open(uploaded)
            stego, meta = dct_encode_demo(img, msg)
            c1, c2 = st.columns(2)
            c1.image(img, caption="Original")
            c2.image(stego, caption="DCT Stego")
            st.caption(f"Encoded {meta['bits']} bits in {meta['blocks']}/{meta['total_blocks']} 8×8 blocks")
            buf = io.BytesIO()
            stego.save(buf, "PNG")
            st.download_button("⬇️ Download", buf.getvalue(), "dct_stego.png", "image/png")
    with tab2:
        uploaded2 = st.file_uploader("Upload DCT stego image", type=["png","bmp"], key="dct_dec")
        if uploaded2 and st.button("DCT Decode ←", type="primary"):
            img2 = PILImage.open(uploaded2)
            out = dct_decode_demo(img2)
            result_box("Decoded message", out if out else "(nothing found)")
            if out:
                st.caption("📋 Copy the decoded message:")
                st.code(out, language=None)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  TEXT STEGANOGRAPHY
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
elif section == "📝 Text Steganography":
    st.header("📝 Text Steganography — Unicode Homoglyphs")
    st.markdown("Replaces certain Latin letters with visually identical Unicode characters (Cyrillic/Greek). Invisible to readers.")
    tab1, tab2 = st.tabs(["🔒 Encode","🔓 Decode"])
    with tab1:
        cover  = st.text_area("Cover text", value="A peaceful message about security and protection of data. Always keep your passwords safe and protect access.", height=110)
        secret = st.text_input("Secret to hide", value="HELLO")
        cap = text_capacity(cover)
        st.caption(f"Capacity: {cap} chars · Need: {len(secret)} chars")
        if st.button("Encode in text", type="primary"):
            if len(secret) > cap:
                st.error("Secret too long for cover text.")
            else:
                stego, bits = text_stego_encode(cover, secret)
                result_box("Stego text (looks identical)", stego, f"Used {bits} bits")
                st.caption("📋 Copy the stego text to use in Decode tab:")
                st.code(stego, language=None)
    with tab2:
        stego_in = st.text_area("Paste stego text", height=110)
        if st.button("Decode hidden message", type="primary"):
            result = text_stego_decode(stego_in)
            result_box("Hidden message", result if result else "(nothing found)")
            if result:
                st.caption("📋 Copy the decoded message:")
                st.code(result, language=None)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  CRYPTANALYSIS
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
elif section == "📊 Cryptanalysis":
    st.header("📊 Cryptanalysis Dashboard")
    tab1, tab2 = st.tabs(["Text analysis","Image χ² steganalysis"])

    with tab1:
        c1, c2 = st.columns(2)
        with c1:
            pt = st.text_area("Plaintext / Sample A",
                              value="THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG", height=100)
        with c2:
            ct = st.text_area("Ciphertext / Sample B",
                              value=vigenere_encrypt("THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG","KEY"),
                              height=100)
        if st.button("Analyse", type="primary"):
            analysis = analyze_cipher(pt, ct)
            show_frequency_chart(analysis)
            show_ic_metrics(analysis)
            kl = analysis.get("kasiski",[])
            st.caption(f"Kasiski estimated key lengths: **{kl}**" if kl else "Not enough repeated trigrams for Kasiski test.")

    with tab2:
        img_up = st.file_uploader("Upload image", type=["png","bmp","jpg"])
        if img_up:
            arr = np.array(PILImage.open(img_up).convert("RGB"))
            chi2 = image_chi_squared(arr)
            st.metric("Chi-squared statistic", f"{chi2:.2f}")
            if chi2 > 200:
                st.warning("⚠️ High χ² — possible LSB steganography detected")
            else:
                st.success("✅ Low χ² — no steganography evidence")
