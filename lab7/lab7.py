#Аналог алгоритма Эль-Гамаля на основе эллиптических кривых 
import random
from typing import Tuple, Optional, List

def egcd(a: int, b: int):
    """
    Расширенный алгоритм Евклида.
    Возвращает (g, x, y) такие, что a*x + b*y = g = gcd(a, b).
    """
    if a == 0:
        return b, 0, 1
    g, x1, y1 = egcd(b % a, a)
    return g, y1 - (b // a) * x1, x1


def inv_mod(a: int, p: int) -> int:
    a %= p
    g, x, _ = egcd(a, p)
    if g != 1:
        raise ValueError("Inverse does not exist")
    return x % p

Point = Optional[Tuple[int, int]]  # None = точка бесконечности


def ec_add(P: Point, Q: Point, a: int, p: int) -> Point:
    """
    Сложение двух точек P и Q на эллиптической кривой y^2 = x^3 + a x + b (mod p).
    """
    # Нейтральный элемент
    if P is None:
        return Q
    if Q is None:
        return P

    x1, y1 = P
    x2, y2 = Q

    # P + (-P) = O
    if x1 == x2 and (y1 + y2) % p == 0:
        return None

    if P == Q:
        # Удвоение точки: наклон касательной
        num = (3 * x1 * x1 + a) % p
        den = inv_mod(2 * y1, p)
    else:
        # Сложение разных точек: секущая
        num = (y2 - y1) % p
        den = inv_mod((x2 - x1) % p, p)

    lam = (num * den) % p
    xr = (lam * lam - x1 - x2) % p
    yr = (lam * (x1 - xr) - y1) % p

    return xr, yr


def ec_mul(k: int, P: Point, a: int, p: int) -> Point:
    """
    Быстрое умножение точки P на скаляр k (алгоритм double-and-add).
    """
    R: Point = None
    Q: Point = P

    while k > 0:
        if k & 1:
            R = ec_add(R, Q, a, p)
        Q = ec_add(Q, Q, a, p)
        k >>= 1
    return R


def legendre_symbol(v: int, p: int) -> int:
    """
    Символ Лежандра (v / p). Возвращает:
    0  если v ≡ 0 (mod p),
    1  если v — квадрат по модулю p,
    p-1 (эквивалентно -1) если v — не квадрат.
    """
    return pow(v, (p - 1) // 2, p)


def sqrt_mod(v: int, p: int) -> Optional[int]:
    if v == 0:
        return 0
    if legendre_symbol(v, p) != 1:
        return None
    return pow(v, (p + 1) // 4, p)


def encode_block(block: bytes, a: int, b: int, p: int, k_bits: int = 32) -> Tuple[int, int]:
    """
    Кодирует блок байтов в точку (x, y) на кривой методом Коблица.
    В x зашивается само сообщение и несколько служебных битов.
    """
    m = int.from_bytes(block, "big")

    for j in range(1 << k_bits):
        candidate = (m << k_bits) | j
        if candidate >= p:
            break
        x = candidate
        rhs = (pow(x, 3, p) + a * x + b) % p
        y = sqrt_mod(rhs, p)
        if y is not None:
            return x, y

    raise RuntimeError("Не удалось закодировать блок в точку на кривой")


def decode_block(x: int, k_bits: int = 32) -> bytes:
    m = x >> k_bits
    if m == 0:
        return b"\x00"
    bl = (m.bit_length() + 7) // 8
    return m.to_bytes(bl, "big")


def encrypt_point(M: Point, Q: Point,
                  G: Point, a: int, p: int, n: int) -> Tuple[Point, Point]:
    """
    Шифрование одной точки M с использованием открытого ключа Q.
    Возвращает пару (C1, C2) = (kG, M + kQ).
    """
    if M is None:
        raise ValueError("Нельзя шифровать точку бесконечности")

    k = random.randrange(1, n)
    C1 = ec_mul(k, G, a, p) 
    S = ec_mul(k, Q, a, p)     
    C2 = ec_add(M, S, a, p)    
    return C1, C2


def decrypt_point(C1: Point, C2: Point, d: int, a: int, p: int) -> Point:
    """
    Расшифрование одной точки по закрытому ключу d.
    M = C2 - d*C1.
    """
    if C1 is None or C2 is None:
        raise ValueError("Некорректный шифротекст (C1 или C2 = бесконечность)")

    S = ec_mul(d, C1, a, p)           
    S_inv = (S[0], (-S[1]) % p)
    M = ec_add(C2, S_inv, a, p)         
    return M


def encrypt_bytes(data: bytes, pub: Point, G: Point,
                  a: int, b: int, p: int, n: int,
                  k_bits: int = 32) -> List[Tuple[Point, Point]]:

    max_len = (p.bit_length() - k_bits - 8) // 8
    if max_len <= 0:
        raise ValueError("Слишком маленький модуль p для заданных параметров кодирования")

    blocks = [data[i:i + max_len] for i in range(0, len(data), max_len)]
    out: List[Tuple[Point, Point]] = []

    for index, blk in enumerate(blocks):
        M = encode_block(blk, a, b, p, k_bits)
        C1, C2 = encrypt_point(M, pub, G, a, p, n)
        out.append((C1, C2))

    return out


def decrypt_bytes(cipher_blocks: List[Tuple[Point, Point]],
                  d: int, a: int, p: int,
                  k_bits: int = 32) -> bytes:
    res = bytearray()
    for C1, C2 in cipher_blocks:
        M = decrypt_point(C1, C2, d, a, p)
        res.extend(decode_block(M[0], k_bits))
    return bytes(res)


def encrypt_text(text: str, pub: Point, G: Point,
                 a: int, b: int, p: int, n: int,
                 k_bits: int = 32, encoding: str = "utf-8") -> List[Tuple[Point, Point]]:
    data = text.encode(encoding)
    return encrypt_bytes(data, pub, G, a, b, p, n, k_bits)


def decrypt_text(cipher_blocks: List[Tuple[Point, Point]],
                 d: int, a: int, p: int,
                 k_bits: int = 32, encoding: str = "utf-8") -> str:
    data = decrypt_bytes(cipher_blocks, d, a, p, k_bits)
    return data.decode(encoding)


if __name__ == "__main__":
    P = 0x8000000000000000000000000000000000000000000000000000000000000431
    A = 0x7
    B = 0x5FBFF498AA938CE739B8E022FBAFEF40563F6E6A3472FC2A514C0CE9DAE23B7E
    N = 0x8000000000000000000000000000000150FE8A1892976154C59CFC193ACCF5B3
    G: Point = (
        0x2,
        0x8E2A8A0E65147D4BD6316030E16D19C85C97F0A9CA267122B96ABBCEA7E8FC8,
    )

    print("Параметры эллиптической кривой:")
    print(f"  p = {hex(P)}")
    print(f"  a = {hex(A)}")
    print(f"  b = {hex(B)}")
    print(f"  G = ({hex(G[0])}, {hex(G[1])})")
    print(f"  n = {hex(N)}")
    print("-" * 70)

    d = random.randrange(1, N)        # закрытый ключ
    Q = ec_mul(d, G, A, P)            # открытый ключ

    print("Сгенерированы ключи:")
    print(f"  Закрытый ключ d = {hex(d)}")
    print(f"  Открытый ключ Q = ({hex(Q[0])}, {hex(Q[1])})")
    print("-" * 70)

    messages = [
        "Hello ECC ElGamal!",
        "Эллиптическая криптография!",
        "   строка  ",
        "Hello, мир!   123",
    ]

    for idx, msg in enumerate(messages, start=1):
        print(f"Тест {idx}")
        print(f"Исходное сообщение: {repr(msg)}")
        raw = msg.encode("utf-8")
        print(f"  UTF-8 байты: {raw}")
        print(f"  В шестнадцатеричном виде: {raw.hex()}")

        cipher = encrypt_text(msg, Q, G, A, B, P, N)
        print(f"  Сообщение разбито на {len(cipher)} блок(ов).")

        C1, C2 = cipher[0]
        print("  Первый блок шифротекста:")
        print(f"    C1 = ({hex(C1[0])}, {hex(C1[1])})")
        print(f"    C2 = ({hex(C2[0])}, {hex(C2[1])})")

        plain = decrypt_text(cipher, d, A, P)
        print(f"  Расшифрованное сообщение: {repr(plain)}")
        print(f"  Совпадает с исходным: {plain == msg}")
        print("-" * 70)
