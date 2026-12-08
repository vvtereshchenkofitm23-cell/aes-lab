"""Типи помилок криптомодуля. Повідомлення не містять секретних даних."""


class AesLabError(Exception):
    """Базова помилка модуля."""


class ParamError(AesLabError):
    """Некоректні параметри шифрування."""


class FormatError(AesLabError):
    """Файл не є коректним контейнером (пошкоджений заголовок, обрізаний файл)."""


class IntegrityError(AesLabError):
    """Тег автентифікації / HMAC не збігся: дані змінено або пошкоджено."""


class BadPasswordError(AesLabError):
    """Неправильний пароль до ключа."""


class KeyPolicyError(AesLabError):
    """Операція заборонена політикою життєвого циклу ключа."""


class KeyReuseError(AesLabError):
    """Спроба повторно використати той самий похідний ключ / salt."""


class KeystoreError(AesLabError):
    """Сховище ключів відсутнє, пошкоджене або змінене."""


class WeakPasswordError(AesLabError):
    """Пароль не відповідає політиці."""
