UINT32_MAX = 0xFFFFFFFF  # 2^32 - 1

# Таблица S-блоков
S_BLOCKS = [
    [4, 10, 9, 2, 13, 8, 0, 14, 6, 11, 1, 12, 7, 15, 5, 3],
    [14, 11, 4, 12, 6, 13, 15, 10, 2, 3, 8, 1, 0, 7, 5, 9],
    [5, 8, 1, 13, 10, 3, 4, 2, 14, 15, 12, 7, 6, 0, 9, 11],
    [7, 13, 10, 1, 0, 8, 9, 15, 14, 4, 6, 12, 11, 2, 5, 3],
    [6, 12, 7, 1, 5, 15, 13, 8, 4, 10, 9, 14, 0, 3, 11, 2],
    [4, 11, 10, 0, 7, 2, 1, 13, 3, 6, 8, 5, 9, 12, 15, 14],
    [13, 11, 4, 1, 3, 15, 5, 9, 0, 10, 14, 7, 6, 8, 2, 12],
    [1, 15, 13, 0, 5, 7, 10, 4, 9, 2, 3, 14, 6, 11, 8, 12]
]

def read_file_bytes(filepath):
    with open(filepath, 'rb') as f:
        return f.read()

def write_file_bytes(filepath, data):
    with open(filepath, 'wb') as f:
        f.write(data)

# Функция сложения по модулю 2^32 (для раунда: блок + подключ)
def add_mod_2_32(block, subkey):
    return (block + subkey) & UINT32_MAX

# Функция подстановки через S-блоки
def s_block_substitution(value):
    result = 0
    for i in range(8):
        block = (value >> (i * 4)) & 0xF 
        # Заменяем по таблице S_BLOCKS[i]
        substituted_block = S_BLOCKS[i][block]
        result |= (substituted_block << (i * 4))
    return result

# Функция циклического сдвига влево на 11 бит
def cycle_rotate_left(value):
    return ((value << 11) & UINT32_MAX) | (value >> (32 - 11))

# Функция генерации подключей для шифрования и дешифрования
def generate_subkeys(key_256_bit):
    subkeys = []
    for i in range(8):
        subkey = (key_256_bit >> (256 - (i + 1) * 32)) & UINT32_MAX
        subkeys.append(subkey)
    
    # Подключи для шифрования: 3 раза подряд + обратный
    encryption_subkeys = []
    for _ in range(3):
        encryption_subkeys.extend(subkeys)
    encryption_subkeys.extend(list(reversed(subkeys)))

    # Подключи для дешифрования: обратный порядок всего списка
    decryption_subkeys = list(reversed(encryption_subkeys))
    
    return encryption_subkeys, decryption_subkeys

# Основная функция шифрования/дешифрования одного 64-битного блока
def gost_block_crypt(block_64_bit, subkeys):
    A = (block_64_bit >> 32) & UINT32_MAX  # left
    B = block_64_bit & UINT32_MAX          # right

    for i in range(32):
        # F-функция: + подключ, S-подстановка, ротация
        f = add_mod_2_32(B, subkeys[i])
        f = s_block_substitution(f)
        f = cycle_rotate_left(f)
        # XOR с левой половиной, новая A
        new_A = f ^ A    # sum mod 2 == XOR

        # Меняем половины: A = старая B, B = новая A
        A = B
        B = new_A

    final_A = B
    final_B = A

    return (final_A << 32) | final_B

def bytes_to_int(bytes_data):
    return int.from_bytes(bytes_data, 'big')

def int_to_bytes(int_data, length):
    return int_data.to_bytes(length, 'big')

# Функция добавления padding (выравнивания) до кратности 8 байт
def padding(data, block_size=8):
    padding_len = block_size - (len(data) % block_size)
    padding = bytes([0]) * padding_len
    return data + padding, padding_len

def unpadding(data, padding_len):
    return data[:-padding_len]

# Основная функция для шифрования/дешифрования данных (режим простой замены)
def gost_simple_substitution(data, subkeys, padding_len=None, encrypt=True):
    block_size = 8 

    if encrypt:
        data, padding_len = padding(data, block_size)

    # Разбиваем данные на блоки по 8 байт
    processed_blocks = []
    for i in range(0, len(data), block_size):
        block_bytes = data[i:i + block_size]
        block_int = bytes_to_int(block_bytes)
        
        processed_block_int = gost_block_crypt(block_int, subkeys)
        processed_block_bytes = int_to_bytes(processed_block_int, block_size)
        processed_blocks.append(processed_block_bytes)

    result = b''.join(processed_blocks)

    # Если дешифруем, убираем padding
    if not encrypt:
        result = unpadding(result, padding_len)

    return result, padding_len if encrypt else None

# Функция обработки файлов: шифр + дешифр + вывод
def process_files(input_file, encrypted_file, decrypted_file, key):
    original_data = read_file_bytes(input_file)
    
    encryption_subkeys, decryption_subkeys = generate_subkeys(key)
    
    encrypted_data, padding_len = gost_simple_substitution(original_data, encryption_subkeys, encrypt=True)
    write_file_bytes(encrypted_file, encrypted_data)
    
    encrypted_data = read_file_bytes(encrypted_file)
    decrypted_data, _ = gost_simple_substitution(encrypted_data, decryption_subkeys, padding_len, encrypt=False)
    write_file_bytes(decrypted_file, decrypted_data)
    
    original_text = original_data.decode('utf-8', errors='replace')
    decrypted_text = decrypted_data.decode('utf-8', errors='replace')
    print(f"Original text: {original_text}")
    print(f"Decrypted text: {decrypted_text}")
    print(f"Match: {original_data == decrypted_data}")

if __name__ == '__main__':
    # Пример 256-битного ключа в двоичном виде (как int)
    key = 0b0001000100100010001100110100010001010101011001100111011110001000100110011010101010111011110011001101110111101110111111110000000000010001001000100011001101000100010101010110011001110111100010001001100110101010101110111100110011011101111011101111111100000000
    
    process_files("input.txt", "encrypted.txt", "decrypted.txt", key)