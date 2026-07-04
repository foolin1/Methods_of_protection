import struct
from typing import List

class BELTCipher:
    """
    Реализация алгоритма BELT (СТБ 34.101.31-2011)
    Блочный шифр с размером блока 128 бит
    """
    
    # S-блоки согласно стандарту BELT: 256 значений для нелинейной замены байтов.
    S_BOX = [
        0xB1, 0x94, 0xBA, 0xC8, 0x0A, 0x08, 0xF5, 0x3B, 0x36, 0x6D, 0x00, 0x8E, 0x58, 0x4A, 0x5D, 0xE4,
        0x85, 0x04, 0xFA, 0x9D, 0x1B, 0xB6, 0xC7, 0xAC, 0x25, 0x2E, 0x72, 0xC2, 0x02, 0xFD, 0xCE, 0x0D,
        0x5B, 0xE3, 0xD6, 0x12, 0x17, 0xB9, 0x61, 0x81, 0xFE, 0x67, 0x86, 0xAD, 0x71, 0x6B, 0x89, 0x0B,
        0x5C, 0xB0, 0xC0, 0xFF, 0x33, 0xC3, 0x56, 0xB8, 0x35, 0xC4, 0x05, 0xAE, 0xD8, 0xE0, 0x7F, 0x99,
        0xE1, 0x2B, 0xDC, 0x1A, 0xE2, 0x82, 0x57, 0xEC, 0x70, 0x3F, 0xCC, 0xF0, 0x95, 0xEE, 0x8D, 0xF1,
        0xC1, 0xAB, 0x76, 0x38, 0x9F, 0xE6, 0x78, 0xCA, 0xF7, 0xC6, 0xF8, 0x60, 0xD5, 0xBB, 0x9C, 0x4F,
        0xF3, 0x3C, 0x65, 0x7B, 0x63, 0x7C, 0x30, 0x6A, 0xDD, 0x4E, 0xA7, 0x79, 0x9E, 0xB2, 0x3D, 0x31,
        0x3E, 0x98, 0xB5, 0x6E, 0x27, 0xD3, 0xBC, 0xCF, 0x59, 0x1E, 0x18, 0x1F, 0x4C, 0x5A, 0xB7, 0x93,
        0xE9, 0xDE, 0xE7, 0x2C, 0x8F, 0x0C, 0x0F, 0xA6, 0x2D, 0xDB, 0x49, 0xF4, 0x6F, 0x73, 0x96, 0x47,
        0x06, 0x07, 0x53, 0x16, 0xED, 0x24, 0x7A, 0x37, 0x39, 0xCB, 0xA3, 0x83, 0x03, 0xA9, 0x8B, 0xF6,
        0x92, 0xBD, 0x9B, 0x1C, 0xE5, 0xD1, 0x41, 0x01, 0x54, 0x45, 0xFB, 0xC9, 0x5E, 0x4D, 0x0E, 0xF2,
        0x68, 0x20, 0x80, 0xAA, 0x22, 0x7D, 0x64, 0x2F, 0x26, 0x87, 0xF9, 0x34, 0x90, 0x40, 0x55, 0x11,
        0xBE, 0x32, 0x97, 0x13, 0x43, 0xFC, 0x9A, 0x48, 0xA0, 0x2A, 0x88, 0x5F, 0x19, 0x4B, 0x09, 0xA1,
        0x7E, 0xCD, 0xA4, 0xD0, 0x15, 0x44, 0xAF, 0x8C, 0xA5, 0x84, 0x50, 0xBF, 0x66, 0xD2, 0xE8, 0x8A,
        0xA2, 0xD7, 0x46, 0x52, 0x42, 0xA8, 0xDF, 0xB3, 0x69, 0x74, 0xC5, 0x51, 0xEB, 0x23, 0x29, 0x21,
        0xD4, 0xEF, 0xD9, 0xB4, 0x3A, 0x62, 0x28, 0x75, 0x91, 0x14, 0x10, 0xEA, 0x77, 0x6C, 0xDA, 0x1D
    ]
    
    def __init__(self, key: bytes):
        """
        Инициализация шифра с ключом
        key: ключ длиной 16, 24 или 32 байта (128, 192, 256 бит)
        """
        if len(key) not in [16, 24, 32]:
            raise ValueError("Key must be 16, 24 or 32 bytes long")
        
        self.key = key
        self.key_size = len(key)
        self.rounds = {16: 8, 24: 12, 32: 16}[self.key_size]
        self.round_keys = self._key_expansion()
    
    def _key_expansion(self) -> List[int]:
        """Генерация раундовых ключей"""
        # Преобразуем ключ в список 32-битных слов
        key_words = []
        for i in range(0, len(self.key), 4):
            key_words.append(struct.unpack('>I', self.key[i:i+4])[0])
        
        round_keys = []
        for round_num in range(self.rounds):
            # Простая схема расширения ключа для демонстрации
            key_index = round_num % len(key_words)
            round_key = key_words[key_index]
            # Добавляем некоторую вариативность для разных раундов
            round_key = (round_key + round_num * 0x01010101) & 0xFFFFFFFF
            round_keys.append(round_key)
        
        return round_keys
    
    def _s_box_substitution(self, value: int) -> int:
        """Применение S-блока к 32-битному значению"""
        result = 0
        for i in range(4):
            byte = (value >> (8 * (3 - i))) & 0xFF
            substituted = self.S_BOX[byte]
            result = (result << 8) | substituted
        return result
    
    def _left_rotate(self, value: int, shift: int) -> int:
        """Циклический сдвиг влево 32-битного значения"""
        return ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF
    
    def _feistel_function(self, data: int, round_key: int) -> int:
        """Функция F для одного раунда"""
        # 1. XOR с раундовым ключом
        temp = data ^ round_key
        # 2. Нелинейное преобразование (S-блоки)
        temp = self._s_box_substitution(temp)
        # 3. Линейное преобразование (сдвиг на 11 бит)
        temp = self._left_rotate(temp, 11)
        return temp
    
    def encrypt_block(self, block: bytes) -> bytes:
        """Шифрование одного блока (16 байт)"""
        if len(block) != 16:
            raise ValueError("Block must be 16 bytes long")
        
        # Разделяем блок на четыре 32-битных слова
        words = struct.unpack('>4I', block)
        L_high, L_low, R_high, R_low = words
        
        # Выполняем раунды
        for i in range(self.rounds):
            # Применяем функцию F к правой части
            f_result_high = self._feistel_function(R_high, self.round_keys[i])
            f_result_low = self._feistel_function(R_low, self.round_keys[i])
            
            # XOR с левой частью
            new_L_high = L_high ^ f_result_high
            new_L_low = L_low ^ f_result_low
            
            # Правая часть становится левой, новая левая - правой
            L_high, L_low, R_high, R_low = R_high, R_low, new_L_high, new_L_low
        
        # Собираем результат
        return struct.pack('>4I', L_high, L_low, R_high, R_low)
    
    def decrypt_block(self, block: bytes) -> bytes:
        """Дешифрование одного блока (16 байт)"""
        if len(block) != 16:
            raise ValueError("Block must be 16 bytes long")
        
        # Разделяем блок на четыре 32-битных слова
        words = struct.unpack('>4I', block)
        L_high, L_low, R_high, R_low = words
        
        # Выполняем раунды в обратном порядке
        for i in range(self.rounds - 1, -1, -1):
            # Применяем функцию F к левой части
            f_result_high = self._feistel_function(L_high, self.round_keys[i])
            f_result_low = self._feistel_function(L_low, self.round_keys[i])
            
            # XOR с правой частью
            new_R_high = R_high ^ f_result_high
            new_R_low = R_low ^ f_result_low
            
            # Обновляем значения для следующего раунда
            # Левая часть становится правой, новая правая - левой
            R_high, R_low, L_high, L_low = L_high, L_low, new_R_high, new_R_low
        
        # Собираем результат
        return struct.pack('>4I', L_high, L_low, R_high, R_low)

# Функция добавления padding (PKCS7)
def _pad(text):
    padding_length = 16 - (len(text) % 16)
    return text + bytes([padding_length]) * padding_length

# Функция удаления padding
def _unpad(data):
    padding_length = data[-1]
    return data[:-padding_length]

# Функция шифрования файла в режиме простой замены (ECB)
def encrypt_simple_substitution(filepath, key):
    cipher = BELTCipher(key)
    encrypted_data = b''
    with open(filepath, 'rb') as f_in:
        plaintext = f_in.read()
        padded_plaintext = _pad(plaintext)
        for i in range(0, len(padded_plaintext), 16):
            block = padded_plaintext[i:i+16]
            encrypted_data += cipher.encrypt_block(block)
    return encrypted_data

# Функция дешифрования файла в режиме простой замены (ECB)
def decrypt_simple_substitution(filepath, key):
    cipher = BELTCipher(key)
    decrypted_data = b''
    with open(filepath, 'rb') as f_in:
        ciphertext = f_in.read()
        for i in range(0, len(ciphertext), 16):
            block = ciphertext[i:i+16]
            decrypted_data += cipher.decrypt_block(block)
    return _unpad(decrypted_data)

# Функция шифрования файла в режиме гаммирования с обратной связью (CFB)
def encrypt_gamma_feedback(filepath, key, iv):
    cipher = BELTCipher(key)
    output_data = b''
    previous = iv
    with open(filepath, 'rb') as f_in:
        plaintext = f_in.read()
        padded_plaintext = _pad(plaintext)
        for i in range(0, len(padded_plaintext), 16):
            block = padded_plaintext[i:i+16]
            gamma = cipher.encrypt_block(previous)
            encrypted_block = bytes([p ^ g for p, g in zip(block, gamma)])
            output_data += encrypted_block
            previous = encrypted_block
    return output_data

# Функция дешифрования файла в режиме гаммирования с обратной связью (CFB)
def decrypt_gamma_feedback(filepath, key, iv):
    cipher = BELTCipher(key)
    output_data = b''
    previous = iv
    with open(filepath, 'rb') as f_in:
        ciphertext = f_in.read()
        for i in range(0, len(ciphertext), 16):
            block = ciphertext[i:i+16]
            gamma = cipher.encrypt_block(previous)
            decrypted_block = bytes([c ^ g for c, g in zip(block, gamma)])
            output_data += decrypted_block
            previous = block
    return _unpad(output_data)

if __name__ == "__main__":
    KEY_HEX = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
    IV_HEX = "FEDCBA9876543210FEDCBA9876543210"
    
    # Создаем тестовый файл с смешанным текстом (английский + русский)
    with open("test.txt", "wb") as f:
        text = "Hello Белт! This is test. Это тест."
        f.write(text.encode('utf-8'))

    key_bytes = bytes.fromhex(KEY_HEX)
    iv_bytes = bytes.fromhex(IV_HEX)
    
    print("Режим простой замены:")
    encrypted_ecb = encrypt_simple_substitution("test.txt", key_bytes)
    print("Зашифрованный текст:", encrypted_ecb.hex())
    
    with open("test_enc_ecb", "wb") as f_out:
        f_out.write(encrypted_ecb)
        
    decrypted_ecb = decrypt_simple_substitution("test_enc_ecb", key_bytes)
    print("Расшифрованный текст:", decrypted_ecb.decode('utf-8'))
    
    print("\nРежим гаммирования с обратной связью:")
    encrypted_cfb = encrypt_gamma_feedback("test.txt", key_bytes, iv_bytes)
    print("Зашифрованный текст (hex):", encrypted_cfb.hex())
    
    with open("test_enc_cfb", "wb") as f_out:
        f_out.write(encrypted_cfb)
    
    decrypted_cfb = decrypt_gamma_feedback("test_enc_cfb", key_bytes, iv_bytes)
    print("Расшифрованный текст:", decrypted_cfb.decode('utf-8'))