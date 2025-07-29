# Chapter 1: Криптографическая защита (Zero-Knowledge)

Добро пожаловать в первое руководство по проекту MyGemini_Zero! Сегодня мы начнем наше путешествие с самой важной темы — вашей конфиденциальности и безопасности. Мы поговорим о том, как MyGemini_Zero использует подход, называемый "Криптографическая защита (Zero-Knowledge)", чтобы обеспечить максимальную приватность ваших данных.

Представьте, что вы хотите хранить свои очень важные и личные записи, такие как ваш Google API-ключ (это как ключ к вашей учетной записи Google для доступа к сервисам ИИ) и всю историю вашей переписки с ботом. Конечно, вы хотите быть уверены, что никто, даже разработчики бота, не сможет их прочитать. Как это сделать?

MyGemini_Zero решает эту задачу, используя принцип "нулевого знания". Это похоже на личный сейф, у которого есть уникальный кодовый замок. Вы, и только вы, знаете этот код (ваш мастер-пароль). Даже создатели сейфа (разработчики бота) не могут его открыть без вашей комбинации. Бот не хранит ваш пароль и не может прочитать зашифрованные данные без него. Он может только *проверить*, что вы ввели правильный пароль, не узнавая сам пароль.

### Ключевые концепции

Давайте разберем основные идеи, лежащие в основе криптографической защиты MyGemini_Zero:

1.  **Zero-Knowledge (Нулевое Знание)**: Это не значит, что бот ничего не знает о вас. Это значит, что бот никогда не хранит ваши самые секретные данные (ваш мастер-пароль) в открытом виде и не может расшифровать ваши конфиденциальные данные (API-ключ, историю сообщений) без вашего активного участия и ввода мастер-пароля.
2.  **Мастер-пароль**: Это ваш основной пароль, который вы устанавливаете при первом использовании бота. Он является "ключом" к вашему "сейфу" с данными. Только он может открыть доступ к вашей зашифрованной информации.
3.  **Соль (Salt)**: Это уникальный набор случайных символов, который генерируется для каждого пользователя. Он смешивается с вашим мастер-паролем перед его обработкой. Соль делает процесс защиты еще более надежным, так как даже если два пользователя выберут один и тот же простой пароль, их "отпечатки" в базе данных будут совершенно разными.
4.  **Хеширование пароля (Password Hashing)**: Вместо того чтобы хранить ваш мастер-пароль в чистом виде (что очень опасно!), бот создает из него "хеш" – уникальный, необратимый "отпечаток". Вы не можете восстановить пароль из хеша, но можете проверить, соответствует ли введенный пароль уже сохраненному хешу. Это как сравнить отпечатки пальцев, не зная, чьи они.
5.  **Ключ шифрования сессии (Session Key)**: Это временный ключ, который генерируется только тогда, когда вы вводите свой мастер-пароль и успешно разблокируете свою сессию. Этот ключ используется для шифрования и дешифрования ваших данных (API-ключа, истории переписки) и хранится только в памяти бота до тех пор, пока ваша сессия активна. Он никогда не записывается на диск. Для этого используется библиотека `cryptography.fernet`.

### Как это работает на практике? (Случай использования)

Представьте, что вы новый пользователь MyGemini_Zero. Вам нужно ввести свой Google API-ключ, чтобы начать пользоваться ботом. Вы также хотите быть уверенными, что ваша переписка останется приватной.

**Шаг 1: Установка мастер-пароля**

Когда вы запускаете бот впервые, он предложит вам установить мастер-пароль.

```python
# Из файла MyGemini_Zero/database/db_manager.py
# (упрощенный пример)

async def set_master_password(user_id: int, password: str):
    """
    Генерирует соль, хеширует пароль и сохраняет их для пользователя.
    """
    # 1. Хешируем пароль
    password_hash = crypto_helpers.hash_password(password)
    # 2. Генерируем уникальную соль
    salt = crypto_helpers.generate_salt()
    
    # 3. Сохраняем хеш и соль в базе данных
    query = "UPDATE users SET master_password_hash = ?, encryption_salt = ? WHERE user_id = ?"
    params = (password_hash, salt, user_id)
    await _execute_query(query, params, is_write_operation=True)
    db_logger.info(f"Мастер-пароль и соль установлены для пользователя {user_id}.")

```

Когда вы вводите свой пароль, бот вызывает функцию `set_master_password`. Внутри этой функции, вспомогательный модуль `crypto_helpers` выполняет главную работу по безопасности:

```python
# Из файла MyGemini_Zero/utils/crypto_helpers.py
# (упрощенный пример)

import os
import bcrypt

def generate_salt() -> bytes:
    """Генерирует криптографически стойкую соль."""
    return os.urandom(16)

def hash_password(password: str) -> bytes:
    """Хеширует пароль с использованием bcrypt."""
    password_bytes = password.encode('utf-8')
    return bcrypt.hashpw(password_bytes, bcrypt.gensalt())

# Пример использования:
# my_password = "мой_очень_секретный_пароль"
# my_hashed_password = hash_password(my_password)
# my_salt = generate_salt()
# print(f"Хеш пароля: {my_hashed_password}")
# print(f"Соль: {my_salt}")
```

Функция `generate_salt()` создает случайные байты, а `hash_password()` использует их вместе с вашим паролем для создания необратимого "отпечатка". Только этот "отпечаток" и соль сохраняются в базе данных. Ваш настоящий пароль никогда не покидает вашу голову (и оперативную память во время ввода)!

**Шаг 2: Ввод API-ключа и хранение данных**

Теперь, когда мастер-пароль установлен, вы можете ввести свой Google API-ключ. Бот зашифрует его, используя ваш мастер-пароль и соль, и сохранит в базе данных. Точно так же, вся ваша история переписки с ботом будет зашифрована перед сохранением.

```python
# Из файла MyGemini_Zero/database/db_manager.py
# (упрощенный пример)

from cryptography.fernet import Fernet
from utils import crypto_helpers

async def set_user_api_key(user_id: int, api_key: str, fernet_instance: Fernet):
    """Шифрует и сохраняет API-ключ пользователя."""
    encrypted_key = crypto_helpers.encrypt_data(api_key, fernet_instance)
    query = "UPDATE users SET api_key = ? WHERE user_id = ?"
    await _execute_query(query, (encrypted_key, user_id), is_write_operation=True)
    # db_logger.info(...)

async def store_message(user_id: int, dialog_id: int, role: str, message_text: str,
                        fernet_instance: Fernet, prompt_tokens: int = 0, # ...
                        content_type: str = 'text'):
    """
    Шифрует и сохраняет сообщение в базу данных.
    """
    # ...
    encrypted_text = crypto_helpers.encrypt_data(message_text, fernet_instance)
    query = """INSERT INTO conversations (user_id, dialog_id, timestamp, role, message_text, # ...) VALUES (?, ?, ?, ?, ?, # ...)"""
    params = (user_id, dialog_id, timestamp, role, encrypted_text, prompt_tokens, # ...)
    await _execute_query(query, params, is_write_operation=True)

```

Здесь `fernet_instance` — это специальный "шифровальщик", который бот создает для вас, используя ваш мастер-пароль и соль.

**Шаг 3: Разблокировка сессии и доступ к данным**

Когда вы снова используете бот, и ваша сессия неактивна (например, после долгого перерыва), бот попросит вас ввести мастер-пароль для разблокировки.

```python
# Из файла MyGemini_Zero/handlers/telegram_helpers.py
# (упрощенный пример)

from telebot import types
from config import settings
from database import db_manager
from utils import localization as loc
import datetime

# Глобальный кэш для ключей сессии, чтобы не пересчитывать их постоянно
user_session_keys: Dict[int, Fernet] = {}

async def check_session_and_prompt_for_unlock(bot: AsyncTeleBot, message: types.Message) -> bool:
    """
    Проверяет, активна ли сессия. Если неактивна, просит пароль.
    """
    user_id = message.from_user.id
    lang_code = await db_manager.get_user_language(user_id)

    session_is_active = await is_session_active(user_id) # Проверяем сессию

    if not session_is_active:
        # Сессия неактивна, просим пароль
        await bot.set_state(user_id, settings.STATE_ZK_WAITING_FOR_PASSWORD_UNLOCK, message.chat.id)
        await bot.reply_to(message, loc.get_text('zk_unlock_prompt', lang_code), reply_markup=types.ReplyKeyboardRemove())
        return False
    else:
        # Сессия активна, обновляем время последней активности
        await db_manager.update_last_session_time(user_id)
        return True

async def is_session_active(user_id: int) -> bool:
    """
    Проверяет, активна ли сессия (есть ли ключ в памяти и не истек ли таймаут).
    """
    if user_id not in user_session_keys:
        return False
    
    last_active_time = await db_manager.get_last_session_time(user_id)
    if not last_active_time:
        return False

    utc_now = datetime.datetime.now(datetime.timezone.utc)
    time_since_last_activity = utc_now - last_active_time
    
    if time_since_last_activity.total_seconds() > settings.SESSION_TIMEOUT_SECONDS:
        # Сессия истекла
        del user_session_keys[user_id]
        return False
    return True
```

Когда вы вводите пароль для разблокировки:

1.  Бот снова хеширует введенный вами пароль (используя соль, сохраненную для вас в базе данных).
2.  Он сравнивает этот новый хеш с тем, что хранится в базе данных. Если они совпадают, это означает, что вы ввели правильный пароль!
3.  Затем, используя ваш мастер-пароль и соль, бот *на лету* генерирует "ключ шифрования сессии" (`Fernet` instance).
4.  Этот ключ временно сохраняется в памяти бота (`user_session_keys`).
5.  Теперь бот может использовать этот ключ для расшифровки ваших данных (Google API-ключа, истории переписки) по мере необходимости.

```python
# Из файла MyGemini_Zero/database/db_manager.py
# (упрощенный пример)

async def verify_master_password(user_id: int, provided_password: str) -> bool:
    """Проверяет предоставленный мастер-пароль."""
    query = "SELECT master_password_hash FROM users WHERE user_id = ?"
    result = await _execute_query(query, (user_id,), fetch_one=True)
    if not result or not result['master_password_hash']:
        return False
    stored_hash = result['master_password_hash']
    return crypto_helpers.verify_password(stored_hash, provided_password)


async def get_user_api_key(user_id: int, fernet_instance: Fernet) -> Optional[str]:
    """Расшифровывает и возвращает API-ключ пользователя."""
    query = "SELECT api_key FROM users WHERE user_id = ?"
    result = await _execute_query(query, (user_id,), fetch_one=True)
    if result and result['api_key']:
        # Дешифруем API-ключ, используя ключ сессии
        return crypto_helpers.decrypt_data(result['api_key'], fernet_instance)
    return None

async def get_conversation_history(dialog_id: int, fernet_instance: Fernet, limit: int = 20) -> List[Dict[str, Any]]:
    """Получает и расшифровывает историю сообщений для конкретного диалога."""
    query = "SELECT role, message_text FROM conversations WHERE dialog_id = ? ORDER BY conversation_id DESC LIMIT ?"
    rows = await _execute_query(query, (dialog_id, limit), fetch_all=True)
    if not rows: return []

    decrypted_history = []
    for row in rows:
        # Дешифруем каждое сообщение
        decrypted_text = crypto_helpers.decrypt_data(row['message_text'], fernet_instance)
        if decrypted_text is None:
            # Обработка ошибки дешифровки
            decrypted_text = "[Ошибка расшифровки]"
        decrypted_history.append({'role': row['role'], 'message_text': decrypted_text})
    return list(reversed(decrypted_history))

```

А вот как `crypto_helpers` помогает получить этот "шифровальщик" и дешифровать данные:

```python
# Из файла MyGemini_Zero/utils/crypto_helpers.py
# (упрощенный пример)

import base64
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend

PBKDF2_ITERATIONS = 480000 # Высокое значение для безопасности

def derive_key(password: str, salt: bytes) -> bytes:
    """
    Создает (деривирует) ключ шифрования из пароля и соли с помощью PBKDF2.
    Этот ключ никогда не хранится на диске.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
        backend=default_backend()
    )
    key = base64.urlsafe_b64encode(kdf.derive(password.encode('utf-8')))
    return key

def get_fernet_instance(password: str, salt: bytes) -> Fernet:
    """
    Создает и возвращает экземпляр Fernet для шифрования/дешифрования.
    """
    derived_key = derive_key(password, salt)
    return Fernet(derived_key)

def decrypt_data(encrypted_data: str, fernet_instance: Fernet) -> Optional[str]:
    """
    Дешифрует строковые данные с помощью предоставленного экземпляра Fernet.
    Возвращает None, если пароль неверный или данные повреждены.
    """
    try:
        decrypted_data = fernet_instance.decrypt(encrypted_data.encode('utf-8'))
        return decrypted_data.decode('utf-8')
    except InvalidToken:
        return None
    except Exception:
        return None

```

`derive_key()` берет ваш пароль и соль, и из них создает надежный криптографический ключ, который используется для инициализации `Fernet`. `Fernet` – это высокоуровневая обертка над мощными алгоритмами шифрования, которая делает шифрование простым и безопасным.

### Внутренняя реализация: что происходит "под капотом"?

Давайте еще раз посмотрим на процесс, но уже с точки зрения взаимодействия компонентов бота.

```mermaid
sequenceDiagram
    participant Пользователь as User
    participant Бот_Telegram as Telegram Bot
    participant Менеджер_БД as DB Manager
    participant Крипто_Хелперы as Crypto Helpers
    participant База_Данных as Database

    Пользователь->>Бот_Telegram: Вводит Мастер-Пароль
    Бот_Telegram->>Менеджер_БД: Вызвать set_master_password(user_id, пароль)
    Менеджер_БД->>Крипто_Хелперы: Генерировать соль
    Крипто_Хелперы-->>Менеджер_БД: Возвращает salt
    Менеджер_БД->>Крипто_Хелперы: Хешировать hash_password(пароль)
    Крипто_Хелперы-->>Менеджер_БД: Возвращает password_hash
    Менеджер_БД->>База_Данных: Сохранить user_id, password_hash, salt
    База_Данных-->>Менеджер_БД: Подтверждение сохранения
    Менеджер_БД-->>Бот_Telegram: Пароль установлен

    alt При необходимости доступа к данным (API-ключ/история)
        Бот_Telegram->>Пользователь: Запрашивает Мастер-Пароль (если сессия неактивна)
        Пользователь->>Бот_Telegram: Вводит Мастер-Пароль
        Бот_Telegram->>Менеджер_БД: Запросить соль пользователя
        Менеджер_БД->>База_Данных: SELECT encryption_salt FROM users WHERE user_id
        База_Данных-->>Менеджер_БД: Возвращает salt
        Менеджер_БД-->>Бот_Telegram: Возвращает salt
        Бот_Telegram->>Крипто_Хелперы: Проверить verify_password(stored_hash, введенный_пароль)
        Крипто_Хелперы-->>Бот_Telegram: Возвращает True/False (пароль верен?)
        alt Если пароль верен
            Бот_Telegram->>Крипто_Хелперы: Создать get_fernet_instance(введенный_пароль, salt)
            Крипто_Хелперы->>Крипто_Хелперы: derive_key(пароль, salt)
            Крипто_Хелперы-->>Крипто_Хелперы: Возвращает session_key
            Крипто_Хелперы-->>Бот_Telegram: Возвращает Fernet_instance (шифровальщик)
            Бот_Telegram->>Бот_Telegram: Сохранить Fernet_instance в кэше сессии (user_session_keys)
            Бот_Telegram->>Менеджер_БД: Запросить get_user_api_key(user_id, Fernet_instance) ИЛИ get_conversation_history(...)
            Менеджер_БД->>База_Данных: SELECT encrypted_data FROM ...
            База_Данных-->>Менеджер_БД: Возвращает encrypted_data
            Менеджер_БД->>Крипто_Хелперы: Дешифровать decrypt_data(encrypted_data, Fernet_instance)
            Крипто_Хелперы-->>Менеджер_БД: Возвращает decrypted_data
            Менеджер_БД-->>Бот_Telegram: Возвращает decrypted_data
            Бот_Telegram->>Пользователь: Использует/отображает расшифрованные данные
        else Пароль неверен
            Бот_Telegram->>Пользователь: Сообщает об ошибке
        end
    end
```

Как вы видите, ваш мастер-пароль НИКОГДА не передается в базу данных. В БД хранится только его безопасный хеш и соль. Когда вам нужен доступ к данным, бот запрашивает у вас пароль, использует его *в памяти* для создания временного ключа шифрования (который также хранится только в памяти на время вашей сессии) и затем использует этот ключ для расшифровки. Как только сессия заканчивается (по таймауту или при выходе), ключ из памяти удаляется, и данные снова становятся недоступными без вашего пароля.

Фактически, в таблице `users` в базе данных SQLite (файл `MyGemini_Zero/database/db_manager.py`) есть специальные поля для этого:

```sql
CREATE TABLE users (
    user_id INTEGER PRIMARY KEY,
    -- ... другие поля
    master_password_hash BLOB, -- Здесь хранится хеш вашего пароля
    encryption_salt BLOB,      -- Здесь хранится уникальная соль
    api_key BLOB,              -- Ваш зашифрованный Google API-ключ
    last_session_ts TEXT       -- Временная метка последней активности для таймаута сессии
)
```

Тип данных `BLOB` (Binary Large Object) используется для хранения двоичных данных, таких как хеши, соли и зашифрованная информация. Это означает, что эти данные хранятся не как обычный текст, а как байты, что делает их еще менее читаемыми без специальной обработки.

А в таблице `conversations`, где хранится история переписки:

```sql
CREATE TABLE conversations (
    conversation_id INTEGER PRIMARY KEY AUTOINCREMENT,
    -- ... другие поля
    message_text BLOB, -- Здесь хранятся зашифрованные сообщения
    -- ...
)
```

Здесь `message_text` также хранится как `BLOB`, содержащий зашифрованный текст вашего диалога.

### Заключение

Криптографическая защита (Zero-Knowledge) – это фундамент приватности в MyGemini_Zero. Она гарантирует, что ваша конфиденциальная информация, включая Google API-ключ и историю переписки, находится под вашим полным контролем. Бот разработан так, чтобы не иметь возможности прочитать ваши данные без вашего мастер-пароля, который известен только вам. Это ключевой аспект, делающий MyGemini_Zero надежным инструментом для личного использования.

В следующей главе мы углубимся в то, как бот обрабатывает ваши запросы и взаимодействует с вами. Вы узнаете о [Системе обработки взаимодействий](02_система_обработки_взаимодействий_.md), которая отвечает за получение сообщений, управление состояниями и отправку ответов.

---

Generated by [AI Codebase Knowledge Builder](https://github.com/The-Pocket/Tutorial-Codebase-Knowledge)