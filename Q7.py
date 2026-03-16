# Q7.py — Known-plaintext attack on LFSR stream cipher

from typing import List, Tuple
from hw2_helper import ASCII2bin, bin2ASCII

# Pdf context is below
ctext = [0, 1, 1, 1, 0, 1, 1, 0, 0, 0, 0, 0, 1, 0, 1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1, 0, 1, 0, 1, 1, 0,
1, 1, 0, 0, 0, 1, 1, 0, 0, 0, 1, 1, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 1, 0, 0, 1, 1, 0, 1, 0, 1, 1,
0, 1, 1, 0, 0, 0, 1, 1, 1, 0, 1, 0, 1, 1, 0, 0, 0, 1, 1, 1, 1, 0, 1, 0, 1, 0, 1, 1, 1, 0, 1, 0, 1, 1, 0,
1, 1, 1, 1, 1, 1, 0, 1, 0, 1, 1, 1, 1, 1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 1,
0, 0, 1, 0, 0, 1, 1, 0, 1, 1, 1, 1, 0, 1, 1, 0, 0, 0, 0, 1, 0, 0, 0, 1, 1, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0,
0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 0, 0, 0, 1, 0, 1,
1, 0, 1, 0, 1, 1, 1, 0, 0, 1, 0, 1, 0, 1, 1, 0, 1, 1, 0, 1, 0, 0, 1, 0, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 1,
1, 0, 0, 0, 1, 1, 0, 0, 1, 0, 0, 1, 1, 1, 1, 1, 1, 0, 0, 1, 0, 1, 1, 0, 1, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1,
0, 1, 0, 1, 0, 0, 1, 0, 1, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1, 0, 0, 1, 1, 0, 0,
1, 0, 1, 0, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0, 0, 0, 1, 1, 0, 1, 0, 0, 1, 0, 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0,
0, 0, 1, 0, 1, 1, 1, 0, 1, 0, 1, 1, 1, 0, 1, 0, 1, 0, 1, 1, 0, 0, 0, 1, 1, 1, 1, 0, 1, 1, 1, 0, 1, 1, 0,
1, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 0, 1, 1, 0, 0, 1, 1, 1, 0,
0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 0, 1, 0, 0, 1, 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 1,
0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 0, 0, 0, 1, 0, 0, 0,
0, 1, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 1, 1, 0, 0,
0, 1, 1, 1, 0, 0, 1, 0, 0, 1, 0, 0, 0, 1, 1, 0, 1, 0, 1, 0, 1, 0, 1, 1, 1, 0, 0, 1, 1, 0, 0, 0, 0, 0, 1,
0, 1, 1, 1, 1, 1, 0, 1, 0, 0, 1, 0, 0, 1, 0, 1, 0, 1, 1, 0, 0, 0, 1, 1, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 1,
0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 1, 1, 1, 0, 0, 1, 0, 0, 1, 0, 1, 1, 0, 1, 1, 0, 0, 0, 1,
0, 1, 0, 1, 1, 0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 1, 0, 1, 0, 1, 0, 1, 0, 0,
1, 1, 1, 0, 0, 0, 1, 1, 0, 0, 1, 0, 0, 0, 1, 1, 0, 1, 0, 1, 0, 1, 1, 1, 1, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1,
1, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 1, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0,
0, 0, 1, 1, 1, 1, 1, 0, 0, 0, 1, 1, 1, 0, 1, 0, 0, 1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 0, 1, 0, 1, 0, 1, 1, 0,
0, 1, 0, 1, 0, 1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 1, 0, 0, 1,
0, 0, 0, 1, 0, 0, 1, 0, 1, 1, 1, 1, 0, 1, 1, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 0, 1, 0, 0, 0, 0,
1, 0, 0]

#) Known prefix and helpers
KNOWN_PREFIX = "Dear Student"  # 12 chars, 7-bit ASCII each -> 84 bits
KNOWN_PREFIX_BITS = ASCII2bin(KNOWN_PREFIX)  # returns list of 0/1 (7-bit per char)

def berlekamp_massey(s: List[int]) -> Tuple[List[int], int]:
    """
    Berlekamp–Massey over GF(2).
    Returns (connection_polynomial C, L) with C[0]=1, degree L=len(C)-1.
    Recurrence: s[n] = sum_{i=1..L} C[i]*s[n-i] (mod 2)
    """
    C = [1]
    B = [1]
    L = 0
    m = 1
    for n in range(len(s)):
        d = s[n]
        for i in range(1, L + 1):
            d ^= (C[i] & s[n - i])
        if d == 1:
            T = C[:]
            pad = [0] * m + B
            if len(C) < len(pad):
                C += [0] * (len(pad) - len(C))
            for i in range(len(pad)):
                C[i] ^= pad[i]
            if 2 * L <= n:
                L_new = n + 1 - L
                B = T
                L = L_new
                m = 1
            else:
                m += 1
        else:
            m += 1
    if len(C) < L + 1:
        C += [0] * ((L + 1) - len(C))
    else:
        C = C[: L + 1]
    return C, L

def generate_with_recurrence(seed: List[int], C: List[int], total: int) -> List[int]:
    """Generate `total` bits using recurrence with initial `seed` (= first L bits)."""
    L = len(C) - 1
    if L == 0:
        return seed[:1] * total
    out = seed[:]
    while len(out) < total:
        nxt = 0
        for i in range(1, L + 1):
            nxt ^= (C[i] & out[-i])
        out.append(nxt)
    return out[:total]

def xor_bits(a: List[int], b: List[int]) -> List[int]:
    return [x ^ y for x, y in zip(a, b)]

def group7_and_ascii(bits: List[int]) -> str:
    # Truncate to multiple of 7; assignment uses 7-bit ASCII
    usable = bits[: (len(bits) // 7) * 7]
    return bin2ASCII(usable)

def is_mostly_printable(s: str, threshold: float = 0.9) -> bool:
    printable = sum(32 <= ord(ch) < 127 for ch in s)
    return (len(s) > 0) and (printable / len(s) >= threshold)

def main():
    print(f"Ciphertext length (bits): {len(ctext)}")

    # 1) Recover the first len(KNOWN_PREFIX_BITS) keystream bits: K = C XOR P
    k_known = xor_bits(ctext[:len(KNOWN_PREFIX_BITS)], KNOWN_PREFIX_BITS)
    print(f"Recovered keystream prefix length: {len(k_known)} bits")

    # 2) Infer the LFSR using Berlekamp–Massey on the known keystream prefix
    C, L = berlekamp_massey(k_known)
    taps = [i for i in range(1, len(C)) if C[i] == 1]
    print(f"Estimated linear complexity L = {L}")
    print("Connection polynomial  C(x) = 1" + "".join(f" + x^{i}" for i in taps))


    # 3) Build full keystream using first L keystream bits as seed

    seed = k_known[:L]
    k_full = generate_with_recurrence(seed, C, len(ctext))

    # 4) Decrypt and render as 7-bit ASCII
    p_bits = xor_bits(ctext, k_full)
    plaintext = group7_and_ascii(p_bits)

    # Checks
    starts_ok = plaintext.startswith(KNOWN_PREFIX)
    print(f"Decrypted starts with known prefix? {'YES' if starts_ok else 'NO'}")
    preview = plaintext[:200].replace('\n', ' ')
    print(f"\nPlaintext preview (first 200 chars):\n{preview}\n")
    print("Is plaintext mostly printable? ", "YES" if is_mostly_printable(plaintext) else "NO")


if __name__ == "__main__":
    main()



'''
Thanks for the Bonus 20  points hocam. Have a great day who reads this message.
Best, Rasul Novruzov.
'''