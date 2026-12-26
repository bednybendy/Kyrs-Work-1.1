import base64
import binascii
import hashlib
import json
from pathlib import Path

RU_LOWER = "абвгдеёжзийклмнопрстуфхцчшщъыьэюя"
RU_UPPER = RU_LOWER.upper()
EN_LOWER = "abcdefghijklmnopqrstuvwxyz"
EN_UPPER = EN_LOWER.upper()
ALPHABETS = (RU_LOWER, RU_UPPER, EN_LOWER, EN_UPPER)

SBOX = [(i * 167 + 13) % 256 for i in range(256)]
INV_SBOX = [0] * 256
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i


def caesar_encrypt(text: str, shift: int) -> str:# Шифрует строку шифром Цезаря, циклически сдвигая русские и английские буквы на shift позиций
    result = []
    for char in text:
        for alphabet in ALPHABETS:
            if char in alphabet:
                idx = (alphabet.index(char) + shift) % len(alphabet)
                result.append(alphabet[idx])
                break
        else:
            result.append(char)
    return "".join(result)


def caesar_decrypt(ciphertext: str, shift: int) -> str: #Расшифровывает строку шифра Цезаря, сдвигая буквы обратно на -shift позиций
    return caesar_encrypt(ciphertext, -shift)


def xor_bytes(data: bytes, key: bytes) -> bytes: #Применяет побитовый XOR к каждому байту data, циклически повторяя байты непустого ключа key
    if not key:
        raise ValueError("Ключ не должен быть пустым")
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def xor_encrypt(text: str, key: str) -> str: #Шифрует UTF-8 строку методом XOR с ключом key и возвращает результат в виде строки Base64
    raw = xor_bytes(text.encode("utf-8"), key.encode("utf-8"))
    return base64.b64encode(raw).decode("ascii")


def xor_decrypt(token: str, key: str) -> str:# Декодирует строку Base64, снимает XOR-маску ключом key и возвращает исходный текст UTF-8
    raw = base64.b64decode(token.encode("ascii"), validate=True)
    return xor_bytes(raw, key.encode("utf-8")).decode("utf-8")


def expand_keys(key: str, rounds: int = 4) -> list[bytes]: #Генерирует (rounds + 1) раундовых ключей по 16 байт из текстового ключа через SHA-256
    if not key:
        raise ValueError("Ключ не должен быть пустым")
    seed = key.encode("utf-8")
    keys = []
    for r in range(rounds + 1):
        digest = hashlib.sha256(seed + bytes([r])).digest()
        keys.append(digest[:16])
    return keys


def add_round_key(state: list[int], round_key: bytes) -> list[int]: #Накладывает (или снимает) 16-байтовый раундовый ключ на блок состояния через побитовый XOR
    return [b ^ k for b, k in zip(state, round_key)]


def sub_bytes(state: list[int], box: list[int]) -> list[int]: #Заменяет каждый байт блока по таблице подстановки box (SBOX при шифровании, INV_SBOX при расшифровании)
    return [box[b] for b in state]


def shift_rows(state: list[int], inverse: bool = False) -> list[int]: #Циклически сдвигает строки матрицы 4×4 на 0, 1, 2 и 3 позиции (влево или вправо при inverse=True)
    out = [0] * 16
    for r in range(4):
        for c in range(4):
            src_c = (c - r) % 4 if inverse else (c + r) % 4
            out[r + 4 * c] = state[r + 4 * src_c]
    return out


def mix_columns_simple(state: list[int]) -> list[int]: #Обратимо перемешивает байты внутри каждого из 4 столбцов через XOR (повторный вызов отменяет операцию)
    out = state[:]
    for c in range(4):
        i = 4 * c
        s0, s1, s2, s3 = state[i : i + 4]
        t = s0 ^ s1 ^ s2 ^ s3
        out[i] = s0 ^ t
        out[i + 1] = s1 ^ t
        out[i + 2] = s2 ^ t
        out[i + 3] = s3 ^ t
    return out


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes: #Дополняет байтовую строку по схеме PKCS#7, чтобы её длина стала кратной block_size
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes: #Проверяет и удаляет дополнение PKCS#7 в конце расшифрованных данных
    if not data or len(data) % block_size != 0:
        raise ValueError("Некорректная длина зашифрованных данных")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size or data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Неверный ключ или повреждённое дополнение")
    return data[:-pad_len]


def encrypt_block(block: bytes, round_keys: list[bytes]) -> bytes: #Шифрует один 16-байтовый блок, прогоняя его через все раунды SP-сети
    rounds = len(round_keys) - 1
    state = add_round_key(list(block), round_keys[0])
    for r in range(1, rounds + 1):
        state = sub_bytes(state, SBOX)
        state = shift_rows(state, inverse=False)
        if r < rounds:
            state = mix_columns_simple(state)
        state = add_round_key(state, round_keys[r])
    return bytes(state)


def decrypt_block(block: bytes, round_keys: list[bytes]) -> bytes: #Расшифровывает один 16-байтовый блок, выполняя раундовые преобразования в обратном порядке
    rounds = len(round_keys) - 1
    state = list(block)
    for r in range(rounds, 0, -1):
        state = add_round_key(state, round_keys[r])
        if r < rounds:
            state = mix_columns_simple(state)
        state = shift_rows(state, inverse=True)
        state = sub_bytes(state, INV_SBOX)
    state = add_round_key(state, round_keys[0])
    return bytes(state)


def simple_aes_encrypt(text: str, key: str, rounds: int = 4) -> str: #Дополняет текст до кратности 16 байтам, шифрует каждый блок упрощённым AES и кодирует результат в Base64
    round_keys = expand_keys(key, rounds)
    padded = pkcs7_pad(text.encode("utf-8"), 16)
    encrypted = b"".join(
        encrypt_block(padded[i : i + 16], round_keys)
        for i in range(0, len(padded), 16)
    )
    return base64.b64encode(encrypted).decode("ascii")


def simple_aes_decrypt(token: str, key: str, rounds: int = 4) -> str: #Декодирует Base64, расшифровывает 16-байтовые блоки, снимает дополнение PKCS#7 и возвращает строку UTF-8
    round_keys = expand_keys(key, rounds)
    raw = base64.b64decode(token.encode("ascii"), validate=True)
    if len(raw) % 16 != 0:
        raise ValueError("Размер шифротекста должен быть кратен 16 байтам")
    decrypted = b"".join(
        decrypt_block(raw[i : i + 16], round_keys)
        for i in range(0, len(raw), 16)
    )
    return pkcs7_unpad(decrypted, 16).decode("utf-8")


STORE_PATH = Path(__file__).with_name("шифротексты.txt")


def load_ciphertexts() -> dict[str, str]:
    if not STORE_PATH.exists():
        return {}
    with STORE_PATH.open("r", encoding="utf-8") as file:
        data = json.load(file)
    if not isinstance(data, dict):
        raise ValueError("Файл хранилища имеет неверный формат")
    return data


def save_ciphertext(name: str, ciphertext: str) -> None:
    records = load_ciphertexts()
    records[name] = ciphertext
    with STORE_PATH.open("w", encoding="utf-8") as file:
        json.dump(records, file, ensure_ascii=False, indent=2)

def main() -> None: #Запускает интерактивное консольное меню для выбора шифра, режима и обработки текста
    while True:
        print("\n=== Выберите шифр ===")
        print("1 — Шифр Цезаря")
        print("2 — XOR (Base64)")
        print("3 — Упрощённый AES (Base64)")
        print("0 — Выход")
        cipher = input("Ваш выбор: ").strip()

        if cipher == "0":
            print("Выход.")
            break
        if cipher not in {"1", "2", "3"}:
            print("Ошибка: введите 1, 2, 3 или 0.")
            continue

        print("\n=== Выберите действие ===")
        print("1 — Зашифровать")
        print("2 — Дешифровать")
        action = input("Ваш выбор: ").strip()
        if action not in {"1", "2"}:
            print("Ошибка: введите 1 или 2.")
            continue

        if action == "2":
            name = input("Имя записи в общем файле (Enter — ввести шифротекст вручную): ").strip()
            if name:
                try:
                    text = load_ciphertexts()[name]
                except KeyError:
                    print(f"Запись «{name}» не найдена в {STORE_PATH.name}.")
                    continue
                except (OSError, json.JSONDecodeError, ValueError) as err:
                    print(f"Не удалось прочитать хранилище: {err}")
                    continue
            else:
                text = input("Введите зашифрованный текст: ")
        else:
            text = input("Введите текст: ")

        try:
            if cipher == "1":
                shift = int(input("Введите сдвиг (целое число): ").strip())
                result = caesar_encrypt(text, shift) if action == "1" else caesar_decrypt(text, shift)
            elif cipher == "2":
                key = input("Введите ключ: ")
                result = xor_encrypt(text, key) if action == "1" else xor_decrypt(text, key)
            else:
                key = input("Введите ключ: ")
                result = simple_aes_encrypt(text, key) if action == "1" else simple_aes_decrypt(text, key)

            print("\nРезультат:")
            print(result)
            if action == "1":
                save_name = input("Имя записи для общего файла (Enter — не сохранять): ").strip()
                if save_name:
                    save_ciphertext(save_name, result)
                    print(f"Шифротекст сохранён в {STORE_PATH.name} под именем «{save_name}».")
        except (ValueError, UnicodeDecodeError, UnicodeEncodeError, binascii.Error, OSError) as err:
            print(f"\nНе удалось выполнить операцию: {err}")


if __name__ == "__main__":
    main()



