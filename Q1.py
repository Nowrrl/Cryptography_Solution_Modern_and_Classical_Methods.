from client import getQ1, checkQ1a, checkQ1b, checkQ1c
from myntl import phi
import sympy


# Helper function to find a generator
def find_generator(n):
    from sympy import factorint, totient
    phi_n = int(totient(n))
    factors = list(factorint(phi_n).keys())

    for g in range(2, n):
        if all(pow(int(g), int(phi_n // q), int(n)) != 1 for q in factors):
            return g
    return None

# MAIN EXECUTION
def main():
    print("Requesting Q1 parameters from server...")
    n, t = getQ1()
    print(f"\nn = {n}\nt = {t}")

    # Part (a): Number of elements in Z*_n
    order = phi(n)
    print(f"\n(a) φ(n) = {order}")
    checkQ1a(order)

    # Part (b): Generator of Z*_n
    g = find_generator(n)
    print(f"\n(b) Generator g = {g}")
    checkQ1b(g)

    # Part (c): Generator of subgroup of order t
    gH = pow(g, order // t, n)
    print(f"\n(c) Subgroup generator gH = {gH}")
    checkQ1c(gH)


if __name__ == "__main__":
    main()