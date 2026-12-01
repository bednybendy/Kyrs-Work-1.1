# Шифр Цезаря для русских и английских букв.

RU_LOWER = "абвгдеёжзийклмнопрстуфхцчшщъыьэюя"
RU_UPPER = RU_LOWER.upper()
EN_LOWER = "abcdefghijklmnopqrstuvwxyz"
EN_UPPER = EN_LOWER.upper()
ALPHABETS = (RU_LOWER, RU_UPPER, EN_LOWER, EN_UPPER)


def caesar_encrypt(text: str, shift: int) -> str:
    """Шифрует текст циклическим сдвигом букв на shift позиций."""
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


def caesar_decrypt(ciphertext: str, shift: int) -> str:
    """Расшифровывает текст, сдвигая буквы обратно на shift позиций."""
    return caesar_encrypt(ciphertext, -shift)


def main() -> None:
    while True:
        print("\n=== Шифр Цезаря ===")
        print("1 — Зашифровать")
        print("2 — Дешифровать")
        print("0 — Выход")
        action = input("Ваш выбор: ").strip()

        if action == "0":
            print("Выход.")
            break
        if action not in {"1", "2"}:
            print("Ошибка: введите 1, 2 или 0.")
            continue

        text = input("Введите текст: ")
        try:
            shift = int(input("Введите сдвиг (целое число): ").strip())
            result = caesar_encrypt(text, shift) if action == "1" else caesar_decrypt(text, shift)
            print("\nРезультат:")
            print(result)
        except ValueError as err:
            print(f"\nНе удалось выполнить операцию: {err}")


if __name__ == "__main__":
    main()
