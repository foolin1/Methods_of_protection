from dataclasses import dataclass
from typing import Optional, Tuple
import secrets
import hashlib

@dataclass(frozen=True)
class CurveParams:
    p: int
    a: int
    b: int
    q: int
    xP: int
    yP: int


CURVE = CurveParams(
    p=0x8000000000000000000000000000000000000000000000000000000000000431,
    a=0x7,
    b=0x5FBFF498AA938CE739B8E022FBAFEF40563F6E6A3472FC2A514C0CE9DAE23B7E,
    q=0x8000000000000000000000000000000150FE8A1892976154C59CFC193ACCF5B3,
    xP=0x2,
    yP=0x8E2A8A0E65147D4BD6316030E16D19C85C97F0A9CA267122B96ABBCEA7E8FC8,
)

Point = Optional[Tuple[int, int]]  # None = точка на бесконечности


def egcd(a: int, b: int) -> Tuple[int, int, int]:
    if a == 0:
        return b, 0, 1
    g, x1, y1 = egcd(b % a, a)
    return g, y1 - (b // a) * x1, x1


def mod_inv(a: int, m: int) -> int:
    a = a % m
    g, x, _ = egcd(a, m)
    if g != 1:
        raise ValueError("Обратного элемента не существует")
    return x % m


def point_add(P: Point, Q: Point, curve: CurveParams = CURVE) -> Point:
    if P is None:
        return Q
    if Q is None:
        return P

    x1, y1 = P
    x2, y2 = Q
    p = curve.p
    a = curve.a

    # P + (-P) = O
    if x1 == x2 and (y1 + y2) % p == 0:
        return None

    if P == Q:
        # удвоение
        lam = (3 * x1 * x1 + a) * mod_inv(2 * y1, p) % p
    else:
        # сложение разных точек
        lam = (y2 - y1) * mod_inv(x2 - x1, p) % p

    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return x3, y3


def scalar_mult(k: int, P: Point, curve: CurveParams = CURVE) -> Point:
    if P is None:
        return None

    k = k % curve.q
    if k == 0:
        return None

    result: Point = None
    addend: Point = P

    while k > 0:
        if k & 1:
            result = point_add(result, addend, curve)
        addend = point_add(addend, addend, curve)
        k >>= 1

    return result


def hash_to_int(message: bytes) -> int:

    digest = hashlib.sha256(message).digest()
    return int.from_bytes(digest, byteorder="big")


@dataclass
class Gost3410KeyPair:
    d: int
    Q: Point


def generate_keypair(curve: CurveParams = CURVE) -> Gost3410KeyPair:
    d = secrets.randbelow(curve.q - 1) + 1
    P = (curve.xP, curve.yP)
    Q = scalar_mult(d, P, curve)
    return Gost3410KeyPair(d=d, Q=Q)


def sign(message: bytes, keypair: Gost3410KeyPair, curve: CurveParams = CURVE) -> Tuple[int, int]:
    alpha = hash_to_int(message)
    e = alpha % curve.q
    if e == 0:
        e = 1

    P = (curve.xP, curve.yP)

    while True:
        k = secrets.randbelow(curve.q - 1) + 1
        C = scalar_mult(k, P, curve)
        if C is None:
            continue

        xC, _ = C
        r = xC % curve.q
        if r == 0:
            continue

        s = (r * keypair.d + k * e) % curve.q
        if s == 0:
            continue

        return r, s


def verify(message: bytes, signature: Tuple[int, int], Q: Point, curve: CurveParams = CURVE) -> bool:
    r, s = signature

    if not (0 < r < curve.q and 0 < s < curve.q):
        return False
    if Q is None:
        return False

    alpha = hash_to_int(message)
    e = alpha % curve.q
    if e == 0:
        e = 1

    v = mod_inv(e, curve.q)
    z1 = (s * v) % curve.q
    z2 = (-r * v) % curve.q

    P = (curve.xP, curve.yP)
    C1 = scalar_mult(z1, P, curve)
    C2 = scalar_mult(z2, Q, curve)
    R = point_add(C1, C2, curve)

    if R is None:
        return False

    xR, _ = R
    return (xR % curve.q) == r


def demo():
    text = input("Введите сообщение для подписи: ").strip()
    message = text.encode("utf-8")

    keys = generate_keypair()
    print("\n--- Ключи ---")
    print("d (закрытый):", hex(keys.d))
    print("Q (открытый):")
    print("  Qx:", hex(keys.Q[0]) if keys.Q else None)
    print("  Qy:", hex(keys.Q[1]) if keys.Q else None)

    r, s = sign(message, keys)
    print("\n--- Подпись ---")
    print("r:", hex(r))
    print("s:", hex(s))

    ok = verify(message, (r, s), keys.Q)
    print("\n--- Проверка ---")
    print("Результат:", "подпись корректна" if ok else "подпись НЕверна")

    tampered = (text + " ").encode("utf-8")
    ok2 = verify(tampered, (r, s), keys.Q)
    print("\n--- Тест устойчивости ---")
    print("Проверка подписи на изменённом сообщении:",
          "корректна (неожиданно)" if ok2 else "неверна (ожидаемо)")


if __name__ == "__main__":
    demo()
