"""
Лабораторная работа №4 — сокращённая реализация алгоритма Мак-Элиса.
"""
import numpy as np
import random
import itertools
import struct
import argparse

N = 96    
K = 48    
T = 2      

def gf2_inv(M: np.ndarray) -> np.ndarray:
    """Обратная матрица в GF(2) через метод Гаусса."""
    M = M.copy().astype(np.uint8)
    n = M.shape[0]
    A = np.concatenate([M, np.eye(n, dtype=np.uint8)], axis=1)

    r = 0
    for c in range(n):
        pivot = None
        for i in range(r, n):
            if A[i, c] == 1:
                pivot = i
                break
        # индекс строки с ведущей единицей
        if pivot is None:
            continue
        
        if pivot != r:
            A[[r, pivot]] = A[[pivot, r]]

        for i in range(n):
            if i != r and A[i, c] == 1:
                A[i] ^= A[r]

        r += 1

    if not np.array_equal(A[:, :n], np.eye(n, dtype=np.uint8)):
        raise ValueError("Матрица не является обратимой")

    return A[:, n:]


def gf2_mul(A, B):
    return (A @ B) % 2


def gf2_vecmul(v, M):
    return (v @ M) % 2

def bytes_to_bits(data: bytes):
    out = np.zeros(len(data) * 8, dtype=np.uint8)
    for i, b in enumerate(data):
        for j in range(8):
            out[i*8 + j] = (b >> (7-j)) & 1
    return out


def bits_to_bytes(bits: np.ndarray) -> bytes:
    L = len(bits)
    out = bytearray((L + 7) // 8)
    for i, bit in enumerate(bits):
        out[i // 8] |= int(bit) << (7 - (i % 8))
    return bytes(out)

def gen_code(n, k):
    A = np.random.randint(0, 2, (k, n-k), dtype=np.uint8)
    G = np.concatenate([np.eye(k, dtype=np.uint8), A], axis=1)
    H = np.concatenate([A.T, np.eye(n-k, dtype=np.uint8)], axis=1)
    return G, H

def syndrome_table(H, t):
    n = H.shape[1]
    table = {}

    def syn(e):
        return tuple((e @ H.T) % 2)

    # вес 0
    table[syn(np.zeros(n, dtype=np.uint8))] = np.zeros(n, dtype=np.uint8)

    # веса 1..t
    for w in range(1, t+1):
        for comb in itertools.combinations(range(n), w):
            e = np.zeros(n, dtype=np.uint8)
            for pos in comb:
                e[pos] = 1
            s = syn(e)
            if s not in table:
                table[s] = e
    return table

def gen_invertible_matrix(k):
    """Генерируем случайную обратимую матрицу S и её обратную."""
    while True:
        S = np.random.randint(0, 2, (k, k), dtype=np.uint8)
        try:
            S_inv = gf2_inv(S)
            return S, S_inv
        except ValueError:
            continue

def cmd_genkey():
    print("[*] Генерация ключей...")

    G, H = gen_code(N, K)
    S, S_inv = gen_invertible_matrix(K)

    perm = np.random.permutation(N)
    perm_inv = np.zeros(N, dtype=np.uint16)
    perm_inv[perm] = np.arange(N, dtype=np.uint16)

    G1 = gf2_mul(S, G)[:, perm]

    with open("pub.key", "wb") as f:
        f.write(struct.pack("<HHH", N, K, T))
        f.write(bits_to_bytes(G1.ravel()))

    with open("sec.key", "wb") as f:
        f.write(struct.pack("<HHH", N, K, T))
        f.write(bits_to_bytes(S_inv.ravel()))
        f.write(struct.pack("<I", N))
        f.write(struct.pack("<" + "H"*N, *perm_inv))
        f.write(bits_to_bytes(H.ravel()))

    print("[+] Ключи созданы.")

def cmd_encrypt(input_file, output_file):
    with open("pub.key", "rb") as f:
        n, k, t = struct.unpack("<HHH", f.read(6))
        G1_bits = f.read()
    G1 = bytes_to_bits(G1_bits).reshape(k, n)

    with open(input_file, "rb") as f:
        data = f.read()
    bits = bytes_to_bits(data)

    blocks = (len(bits) + k - 1) // k
    padded = np.zeros(blocks*k, dtype=np.uint8)
    padded[:len(bits)] = bits

    C_all = []

    for i in range(blocks):
        m = padded[i*k:(i+1)*k]
        c = gf2_vecmul(m, G1)

        # добавляем ≤T ошибок
        e = np.zeros(n, dtype=np.uint8)
        w = random.randint(0, T)
        if w > 0:
            for pos in random.sample(range(n), w):
                e[pos] = 1
        c ^= e
        C_all.append(c)

    C_bits = np.concatenate(C_all)

    with open(output_file, "wb") as f:
        f.write(struct.pack("<HHHII", n, k, t, len(bits), blocks))
        f.write(bits_to_bytes(C_bits))

    print(f"[+] Зашифровано → {output_file}")

def cmd_decrypt(input_file, output_file):
    with open("sec.key", "rb") as f:
        n, k, t = struct.unpack("<HHH", f.read(6))

        S_inv_bits = f.read((k*k+7)//8)
        S_inv = bytes_to_bits(S_inv_bits)[:k*k].reshape(k, k)

        perm_n = struct.unpack("<I", f.read(4))[0]
        perm_inv = np.array(struct.unpack("<" + "H"*perm_n, f.read(2*perm_n)))

        H_bits = f.read()
        H = bytes_to_bits(H_bits)[:(n-k)*n].reshape(n-k, n)

    with open(input_file, "rb") as f:
        n2, k2, t2, orig_bits, blocks = struct.unpack("<HHHII", f.read(14))
        C_bits = bytes_to_bits(f.read())[:blocks*n]

    assert (n, k, t) == (n2, k2, t2)

    table = syndrome_table(H, t)

    M_bits = np.zeros(blocks*k, dtype=np.uint8)

    for i in range(blocks):
        C = C_bits[i*n:(i+1)*n]
        C1 = C[perm_inv]                  # применение P^{-1}
        S = (C1 @ H.T) % 2                # синдром
        e = table[tuple(S)]               # вектор ошибки
        C_corr = C1 ^ e                   # исправленное слово
        M1 = C_corr[:k]                                                                     
        M = gf2_vecmul(M1, S_inv)
        M_bits[i*k:(i+1)*k] = M

    M_bits = M_bits[:orig_bits]
    with open(output_file, "wb") as f:
        f.write(bits_to_bytes(M_bits))

    print(f"[+] Расшифровано → {output_file}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Алгоритм Мак-Элиса (сокращённая версия)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("genkey", help="Сгенерировать ключи")

    p_enc = sub.add_parser("encrypt", help="Шифрование файла")
    p_enc.add_argument("input", type=str)
    p_enc.add_argument("output", type=str)

    p_dec = sub.add_parser("decrypt", help="Дешифрование файла")
    p_dec.add_argument("input", type=str)
    p_dec.add_argument("output", type=str)

    args = parser.parse_args()

    if args.cmd == "genkey":
        cmd_genkey()
    elif args.cmd == "encrypt":
        cmd_encrypt(args.input, args.output)
    elif args.cmd == "decrypt":
        cmd_decrypt(args.input, args.output)
