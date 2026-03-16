#Q6 implementation

from typing import List, Tuple

def berlekamp_massey(s: List[int]) -> Tuple[List[int], int]:
    """
    Berlekamp–Massey over GF(2).
    Returns (connection_polynomial C, L) where:
      C[0]=1 and for k>0, C[k] is the tap at x^k. Degree L = len(C)-1.
    Recurrence: s[n] = sum_{k=1..L} C[k]*s[n-k]  (mod 2)
    """
    C = [1]
    B = [1]
    L = 0
    m = 1
    b = 1
    for n in range(len(s)):
        # compute discrepancy d = s[n] + sum_{i=1..L} C[i] * s[n-i]
        d = s[n]
        for i in range(1, L+1):
            d ^= (C[i] & s[n-i])
        if d == 1:
            T = C[:]  # copy
            # C = C + x^m * B  (polynomial add over GF(2))
            pad = [0]*m + B
            if len(C) < len(pad):
                C += [0]*(len(pad)-len(C))
            for i in range(len(pad)):
                C[i] ^= pad[i]
            if 2*L <= n:
                L_new = n + 1 - L
                B = T
                L = L_new
                m = 1
                b = 1
            else:
                m += 1
        else:
            m += 1
    # Ensure length == L+1
    if len(C) < L+1:
        C += [0]*((L+1) - len(C))
    else:
        C = C[:L+1]
    return C, L

def lfsr_verify_and_predict(seq: List[int], C: List[int], L: int, k_future: int = 32) -> Tuple[bool, List[int]]:
    """Verify recurrence reproduces seq; then predict next k_future bits."""
    if L == 0:
        # constant sequence
        ok = all(bit == seq[0] for bit in seq)
        future = [seq[0]]*k_future
        return ok, future
    # Verify
    ok = True
    for n in range(L, len(seq)):
        pred = 0
        for i in range(1, L+1):
            pred ^= (C[i] & seq[n-i])
        if pred != seq[n]:
            ok = False
            break
    # Predict k_future bits
    state = seq[-L:].copy()
    future = []
    for _ in range(k_future):
        nxt = 0
        for i in range(1, L+1):
            nxt ^= (C[i] & state[-i])
        future.append(nxt)
        state.append(nxt)
        state = state[-L:]
    return ok, future

def analyze(name: str, seq: List[int], predict_threshold_ratio: float = 0.5):
    N = len(seq)
    C, L = berlekamp_massey(seq)
    ok, future = lfsr_verify_and_predict(seq, C, L, k_future=32)

    # taps as exponents where coefficient is 1 (excluding C[0])
    taps = [i for i in range(1, len(C)) if C[i] == 1]
    # heuristic: predictable if recurrence reproduces and L is small vs length
    predictable = ok and (L <= int(predict_threshold_ratio * N))

    print(f"\n=== {name} ===")
    print(f"Length N = {N}")
    print(f"Linear complexity L = {L}")
    print(f"Connection polynomial degree L: C(x) = 1 + " +
          " + ".join([f"x^{i}" for i in taps]) if taps else "Connection polynomial: C(x)=1")
    print(f"Reproduces given sequence? {'YES' if ok else 'NO'}")
    print(f"Predictable (L <= {int(predict_threshold_ratio*N)} and reproducible)? {'YES' if predictable else 'NO'}")
    print(f"Next 32 predicted bits: {future}")

def main():
    # Numbers from the pdf
    x1 = [0, 0, 1, 1, 1, 0, 1, 0, 0, 1, 1, 1, 0, 1, 0, 0, 1, 1, 1, 0, 1, 0, 0, 1, 1, 1, 0, 1, 0, 0, 1,
1, 1, 0, 1, 0, 0, 1, 1, 1, 0, 1, 0, 0, 1, 1, 1, 0, 1, 0, 0, 1, 1, 1, 0, 1, 0, 0, 1, 1, 1, 0, 1, 0,
0, 1, 1, 1, 0, 1, 0, 0, 1, 1, 1, 0, 1, 0, 0, 1, 1, 1, 0, 1, 0, 0, 1, 1, 1, 0, 1, 0, 0, 1, 1, 1, 0,
1, 0, 0]
    x2 = [1, 1, 1, 0, 1, 0, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 0, 0, 1, 0, 0, 0, 0, 1, 1, 0, 1, 0, 0,
1, 0, 0, 0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1, 1, 0, 1, 1, 1, 0, 1, 0, 1, 0, 0, 1, 0, 1, 1, 0, 0, 0,
1, 0, 0, 1, 0, 1, 0, 1, 1, 1, 1, 1, 1, 0, 0, 1, 1, 0, 1, 1, 1, 0, 1, 1, 1, 0, 1, 0, 0, 1, 0, 1, 1,
1, 0, 1]
    x3 = [1, 0, 1, 0, 1, 0, 1, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 1, 0, 0, 1,
0, 1, 1, 0, 0, 0, 0, 1, 1, 0, 1, 0, 0, 1, 0, 0, 1, 0, 1, 1, 0, 1, 1, 0, 0, 1, 1, 0, 0, 0, 1, 0, 0,
0, 1, 0, 1, 0, 0, 1, 0, 0, 0, 0, 1, 1, 1, 1, 1, 0, 0, 0, 1, 0, 1, 1, 0, 1, 0, 0, 0, 1, 1, 0, 0, 0,
1, 1, 1]

    # Run analysis
    analyze("x1", x1)
    analyze("x2", x2)
    analyze("x3", x3)

if __name__ == "__main__":
    main()
