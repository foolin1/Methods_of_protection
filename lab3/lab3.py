import secrets
import hashlib
from sympy import isprime

def extended_gcd(a, b):
    """
    Расширенный алгоритм Евклида. Возвращает (gcd, x, y)
    такие, что a*x + b*y = gcd.
    """
    if a == 0:
        return b, 0, 1
    d, x1, y1 = extended_gcd(b % a, a)
    x = y1 - (b // a) * x1
    y = x1
    return d, x, y

def generate_keys(bit_length=512):
    """
    Генерирует пару ключей для криптосистемы Рабина.
    p и q выбираются такими, что p ≡ 3 (mod 4) и q ≡ 3 (mod 4).
    Использует крипто-безопасный рандом.
    """
    p = 4
    q = 4
    while (p % 4) != 3 or not isprime(p):
        p = secrets.randbits(bit_length)

    while (q % 4) != 3 or not isprime(q) or q == p:
        q = secrets.randbits(bit_length)

    n = p * q
    return n, (p, q)  # (Открытый ключ), (Закрытый ключ)

def decrypt(c, p, q):
    """
    Расшифровывает шифротекст C с помощью закрытого ключа (p, q).
    Возвращает 4 возможных целочисленных корня.
    """
    n = p * q
    # Вычисляем квадратные корни по модулю p и q
    mp = pow(c, (p + 1) // 4, p)
    mq = pow(c, (q + 1) // 4, q)

    # Используем расширенный алгоритм Евклида для нахождения yp и yq
    _, yp, yq = extended_gcd(p, q)

    # Китайская теорема об остатках для нахождения 4-х корней
    r1 = (yp * p * mq + yq * q * mp) % n
    r2 = n - r1
    r3 = (yp * p * mq - yq * q * mp) % n
    r4 = n - r3
    
    return [r1, r2, r3, r4]

def encrypt_file(input_filename, output_filename, n):
    """
    Шифрует содержимое входного файла и сохраняет в выходной (бинарный формат).
    Добавляет checksum для верификации при дешифровании. Он гарантирует, что искаженные данные не изменены.
    """
    # Размер чанка в байтах (с учётом места под 4-байтовый checksum)
    chunk_size = ((n.bit_length() - 1) // 8) - 4
    # Фиксированный размер для шифротекста (c < n)
    c_size = (n.bit_length() + 7) // 8
    
    with open(input_filename, 'rb') as f_in, open(output_filename, 'wb') as f_out:
        while True:
            chunk = f_in.read(chunk_size)
            if not chunk:
                break
            
            # Вычисляем checksum (4 байта от SHA-256)
            checksum = hashlib.sha256(chunk).digest()[:4]
            full_chunk = chunk + checksum
            
            # Конвертируем в число и шифруем
            m_int = int.from_bytes(full_chunk, 'big')
            c = pow(m_int, 2, n)
            
            # Записываем как байты фиксированного размера
            f_out.write(c.to_bytes(c_size, 'big'))
            
    print(f"Файл '{input_filename}' зашифрован в '{output_filename}' (бинарный).")

def decrypt_file(input_filename, output_filename, p, q):
    """
    Расшифровывает содержимое входного файла и сохраняет в выходной.
    Проверяет checksum для выбора правильного корня.
    """
    n = p * q
    # Фиксированный размер для чтения шифротекста
    c_size = (n.bit_length() + 7) // 8
    
    with open(input_filename, 'rb') as f_in, open(output_filename, 'wb') as f_out:
        while True:
            c_bytes = f_in.read(c_size)
            if not c_bytes:
                break
            if len(c_bytes) < c_size:
                print("Неполный блок шифротекста, пропускаем.")
                break
            
            c = int.from_bytes(c_bytes, 'big')
            
            # Получаем 4 возможных корня
            roots = decrypt(c, p, q)
            print (roots)

            # Ищем правильный корень по checksum
            correct_chunk = None
            for r in roots:
                num_bytes = (r.bit_length() + 7) // 8
                if num_bytes < 4:
                    continue
                full = r.to_bytes(num_bytes, 'big')
                data = full[:-4]
                check = full[-4:]
                if check == hashlib.sha256(data).digest()[:4]:
                    correct_chunk = data
                    break

            if correct_chunk is not None:
                f_out.write(correct_chunk)
            else:
                print("Не найден валидный корень для блока — возможна ошибка дешифрования.")

    print(f"Файл '{input_filename}' расшифрован в '{output_filename}'.")

if __name__ == '__main__':
    print("Генерация ключей (может занять несколько секунд)...")
    public_key, private_key = generate_keys(512)
    n = public_key
    p, q = private_key
    
    print(f"Открытый ключ (n) сохранен в 'public_key.txt'")
    with open("public_key.txt", "w") as f:
        f.write(str(n))
        
    print(f"Закрытый ключ (p, q) сохранен в 'private_key.txt'")
    with open("private_key.txt", "w") as f:
        f.write(f"{p}\n{q}")

    with open("plaintext.txt", "w", encoding='utf-8') as f:
        f.write("Тестовое сообщение. Test message with і, ў")
        
    encrypt_file("plaintext.txt", "encrypted.bin", n)
    
    decrypt_file("encrypted.bin", "decrypted.txt", p, q)
    
    print("\nСодержимое расшифрованного файла 'decrypted.txt':")
    with open("decrypted.txt", "r", encoding='utf-8') as f:
        print(f.read())