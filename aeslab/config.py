"""Параметри за замовчуванням криптомодуля AES-Lab."""

APP_NAME = "AES-Lab"
APP_VERSION = "1.0"

# --- Виведення ключів (завдання 1) ---------------------------------------
PBKDF2_ITERATIONS = 600_000      # рекомендація OWASP (2023) для PBKDF2-HMAC-SHA256
PBKDF2_MIN_ITERATIONS = 300_000  # менше значення відхиляється
MASTER_KEY_BYTES = 32            # майстер-ключ 256 біт
KDF_SALT_BYTES = 16              # випадковий salt для PBKDF2
FILE_SALT_BYTES = 16             # випадковий salt для HKDF (унікальний ключ кожного файлу)
ALLOWED_KEY_BITS = (128, 192, 256)
KEY_MAX_USES = 100               # ліміт шифрувань одним майстер-ключем
KEY_TTL_DAYS = 180               # строк дії ключа для шифрування
PASSWORD_MIN_LEN = 12

# --- Шифрування (завдання 2) ---------------------------------------------
AES_BLOCK_BITS = 128             # фіксований розмір блоку AES
CHUNK_SIZE = 1024 * 1024         # потокова обробка шматками по 1 МіБ
MAGIC = b"AEF\x01"               # AES Encrypted File, версія формату 1
FORMAT_VERSION = 1
MAX_HEADER = 4096

# --- Файли застосунку ------------------------------------------------------
KEYSTORE_PATH = "keystore.json"
LOG_PATH = "logs/audit.jsonl"

# --- Застосунок (завдання 4-5) --------------------------------------------
AUTOLOCK_SECONDS = 600           # автоматичне блокування ключа після простою
BRUTEFORCE_THRESHOLD = 3         # кількість невдалих паролів для інциденту
BRUTEFORCE_WINDOW_SEC = 300
