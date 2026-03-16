from client import getQ2, checkQ2
from Crypto.Util.number import long_to_bytes, inverse

def main():
    print("Requesting Q2 parameters from server...")
    e, c = getQ2()
    print(f"Received:\ne = {e}\nc = {c}\n")

    # p and q from pdf.
    p = int(("16431586610720153199864252365707229370347285754020959317998306711133"
             "77074708136276795105152571799710921959008913123653306035318032605842"
             "33768036394342894525403690253625076560651413415828565440613077255170"
             "82236435976711753877312539669440650285366421871190378564312849445730"
             "0739360662791265602036171015366179651"))
    q = int(("13726709758716129795512715868284328668905065309682036482491408285246"
             "14612176289467068294784619684124035900489866487685003685537245867225"
             "96561629020074743424327553196739882711655841873321883946291743451244"
             "73875135478876861492797525638062686479880171079849904010647924695910"
             "8714304856406026113625762964865435633"))

    n = p * q
    phi_n = (p - 1) * (q - 1)
    d = inverse(e, phi_n)

    m = pow(c, d, n)                # integer plaintext
    k = (n.bit_length() + 7) // 8   # modulus length in bytes
    pt = long_to_bytes(m)
    if len(pt) < k:                 # left-pad to full block length
        pt = b"\x00" * (k - len(pt)) + pt

    # PKCS#1 v1.5 unpadding
    # Format after RSA decryption is: 0x00 || 0x02 || PS (nonzero) || 0x00 || MESSAGE
    if len(pt) >= 3 and pt[0] == 0x00 and pt[1] in (0x01, 0x02):
        sep = pt.find(b"\x00", 2)
        if sep != -1:
            pt = pt[sep + 1:]       # strip padding, keep the message

    # Now we  decode to Unicode text
    message = long_to_bytes(m).decode('latin-1')

    print("Decrypted message:", message, )
    checkQ2(message)

if __name__ == "__main__":
    main()
