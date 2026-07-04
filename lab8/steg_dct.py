import argparse
from typing import List, Tuple, Optional
import jpeglib


LEN_BITS = 32               # 32-битный заголовок длины сообщения (в байтах)
COEF_POS = (7, 7)           # фиксированный DCT-коэффициент в каждом 8×8 блоке (как в примере)
ENCODING = "utf-8"


def _int_to_bits(x: int, width: int) -> List[int]:
    return [(x >> (width - 1 - i)) & 1 for i in range(width)]


def _bytes_to_bits(data: bytes) -> List[int]:
    out: List[int] = []
    for b in data:
        for i in range(8):
            out.append((b >> (7 - i)) & 1)
    return out


def _bits_to_bytes(bits: List[int]) -> bytes:
    if len(bits) % 8 != 0:
        raise ValueError("Число битов не кратно 8.")
    res = bytearray()
    for i in range(0, len(bits), 8):
        v = 0
        for j in range(8):
            v = (v << 1) | (bits[i + j] & 1)
        res.append(v)
    return bytes(res)


def _get_y_plane(im) -> Tuple[object, object, bool]:
    """
    Возвращает (y_view, setter_target, has_leading_dim)
    В разных версиях jpeglib Y бывает (H/8,W/8,8,8) или (1,H/8,W/8,8,8).
    """
    y = im.Y
    if getattr(y, "ndim", 0) == 5 and y.shape[0] == 1:
        return y[0], y, True
    return y, im, False


def _set_lsb(coef: int, bit: int) -> int:
    """
    Подгоняем младший бит coef под bit с минимальным изменением.
    Для отрицательных коэффициентов тоже корректно: parity задаётся coef & 1.
    """
    bit &= 1
    if (coef & 1) == bit:
        return coef
    # Меняем на +/-1 (это минимальная правка коэффициента)
    # Если coef == 0 и bit == 1 -> станет 1 (OK).
    # Если coef == 0 и bit == 0 -> останется 0 (OK).
    return coef + 1 if (coef + 1) & 1 == bit else coef - 1


def _block_coords(y) -> List[Tuple[int, int]]:
    h_blocks, w_blocks = y.shape[0], y.shape[1]
    return [(by, bx) for by in range(h_blocks) for bx in range(w_blocks)]


def embed_text(input_jpg: str, output_jpg: str, message: str, encoding: str = ENCODING) -> None:
    data = message.encode(encoding)
    bits = _int_to_bits(len(data), LEN_BITS) + _bytes_to_bits(data)

    im = jpeglib.read_dct(input_jpg)
    y, y_holder, had_leading = _get_y_plane(im)

    coords = _block_coords(y)
    capacity = len(coords)  # 1 бит на блок
    if len(bits) > capacity:
        raise ValueError(f"Недостаточно блоков: нужно {len(bits)} бит, доступно {capacity} бит.")

    u, v = COEF_POS
    for i, bit in enumerate(bits):
        by, bx = coords[i]
        coef = int(y[by, bx, u, v])
        y[by, bx, u, v] = _set_lsb(coef, bit)

    # вернуть Y на место
    if had_leading:
        y_holder[0] = y
        im.Y = y_holder
    else:
        im.Y = y

    im.write_dct(output_jpg)
    print("OK: сообщение встроено.")
    print(f"input : {input_jpg}")
    print(f"output: {output_jpg}")


def extract_text(input_jpg: str, encoding: str = ENCODING) -> str:
    im = jpeglib.read_dct(input_jpg)
    y, _, _ = _get_y_plane(im)

    coords = _block_coords(y)
    if len(coords) < LEN_BITS:
        raise ValueError("Слишком мало блоков для заголовка длины.")

    u, v = COEF_POS

    # 1) длина (32 бита)
    length = 0
    for i in range(LEN_BITS):
        by, bx = coords[i]
        coef = int(y[by, bx, u, v])
        length = (length << 1) | (coef & 1)

    # проверка реалистичности длины
    max_bytes = (len(coords) - LEN_BITS) // 8
    if length < 0 or length > max_bytes:
        raise ValueError(f"Неверная длина сообщения: {length} байт (максимум {max_bytes}).")

    # 2) данные
    need_bits = length * 8
    bits: List[int] = []
    for i in range(LEN_BITS, LEN_BITS + need_bits):
        by, bx = coords[i]
        coef = int(y[by, bx, u, v])
        bits.append(coef & 1)

    data = _bits_to_bytes(bits)
    return data.decode(encoding, errors="strict")


def main():
    p = argparse.ArgumentParser(description="JPEG DCT-LSB steganography (Y channel, coef (7,7), 32-bit length header).")
    sub = p.add_subparsers(dest="cmd", required=True)

    e = sub.add_parser("embed", help="Встроить сообщение в JPEG")
    e.add_argument("-i", "--input", required=True, help="Исходный JPEG")
    e.add_argument("-o", "--output", required=True, help="Стего-JPEG")
    mg = e.add_mutually_exclusive_group(required=True)
    mg.add_argument("-m", "--message", help="Сообщение строкой")
    mg.add_argument("--message-file", help="Файл с сообщением")
    e.add_argument("--enc", default=ENCODING, help="Кодировка (по умолчанию utf-8)")

    x = sub.add_parser("extract", help="Извлечь сообщение из JPEG")
    x.add_argument("-i", "--input", required=True, help="Стего-JPEG")
    x.add_argument("-o", "--output", help="Куда сохранить текст (если не указано — печать в консоль)")
    x.add_argument("--enc", default=ENCODING, help="Кодировка (по умолчанию utf-8)")

    args = p.parse_args()

    if args.cmd == "embed":
        if args.message_file:
            with open(args.message_file, "r", encoding=args.enc) as f:
                msg = f.read()
        else:
            msg = args.message
        embed_text(args.input, args.output, msg, encoding=args.enc)

    if args.cmd == "extract":
        msg = extract_text(args.input, encoding=args.enc)
        if args.output:
            with open(args.output, "w", encoding=args.enc) as f:
                f.write(msg)
            print("OK: сообщение извлечено и сохранено.")
            print(f"output: {args.output}")
        else:
            print("Извлечённое сообщение:")
            print(msg)


if __name__ == "__main__":
    main()
