# Q5.py

import random
from lfsr import LFSR, FindPeriod

def taps_from_poly(deg, exponents):
    """
    Building the C array expected by lfsr.LFSR for a connection polynomial over GF(2).
    If p(x) = 1 + sum_{k in exponents} x^k and deg = max(exponents),
    then C[0] = 1, and for every k in exponents set C[k] = 1 (length = deg+1).
    """
    C = [0]*(deg+1)
    C[0] = 1
    for k in exponents:
        if k > deg:
            raise ValueError("Exponent exceeds degree")
        C[k] = 1
    return C

def period_for_poly(deg, exponents, trials=5):
    """
    We Try several random non-zero seeds. For a primitive polynomial, every non-zero seed
    should yield period 2^deg - 1.
    """
    C = taps_from_poly(deg, exponents)
    max_period = (1 << deg) - 1
    results = []
    for _ in range(trials):
        # random non-zero initial state
        S = [random.randint(0, 1) for _ in range(deg)]
        if all(b == 0 for b in S):
            S[random.randrange(deg)] = 1
        # generate at least two periods worth of bits then measure
        length = max_period * 2 if deg <= 12 else max_period + 2000
        ks = []
        # copy state so trials are independent
        state = S[:]
        for _ in range(length):
            ks.append(LFSR(C, state))
        T = FindPeriod(ks)
        results.append((S, T, T == max_period))
    return max_period, results

def main():
    # p1(x) = x^8 + x^4 + x^3 + x^2 + 1
    # p2(x) = x^4 + x^2 + 1
    # p3(x) = x^5 + x^2 + 1
    polys = [
        ("p1", 8,  [8,4,3,2]),
        ("p2", 4,  [4,2]),
        ("p3", 5,  [5,2]),
    ]
    for name, deg, exps in polys:
        print(f"\n=== {name}: degree L={deg}, taps exponents={exps} ===")
        maxP, trials = period_for_poly(deg, exps, trials=6)
        print(f"Target (maximum) period: {maxP}")
        all_full = True
        for i,(seed,T,is_full) in enumerate(trials,1):
            status = "FULL" if is_full else "short"
            print(f"  trial {i}: period={T}  -> {status}")
            all_full &= is_full
        if all_full:
            print(f"Conclusion for {name}: Maximum period (polynomial behaves primitive for tested seeds).")
        else:
            print(f"Conclusion for {name}: Not maximum period (at least one seed gave shorter cycle).")

if __name__ == "__main__":
    main()
