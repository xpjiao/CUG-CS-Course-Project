from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
from functools import lru_cache

from Crypto.Cipher import AES


PBKDF2_PREFIX = "pbkdf2_sha256"
PBKDF2_ITERATIONS = 200_000
ENC_PREFIX = "enc:v1:"
_PAY_PASSWORD_RE = re.compile(r"^\d{6}$")


def hash_secret(secret: str, *, iterations: int = PBKDF2_ITERATIONS) -> str:
    if not secret:
        raise ValueError("密码不能为空")

    salt = os.urandom(16)
    derived = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt, iterations)
    salt_b64 = base64.urlsafe_b64encode(salt).decode("ascii")
    derived_b64 = base64.urlsafe_b64encode(derived).decode("ascii")
    return f"{PBKDF2_PREFIX}${iterations}${salt_b64}${derived_b64}"


def verify_secret_hash(secret: str, stored_hash: str | None) -> bool:
    if not stored_hash or not secret:
        return False

    if stored_hash.startswith(f"{PBKDF2_PREFIX}$"):
        try:
            _, iteration_text, salt_b64, hash_b64 = stored_hash.split("$", 3)
            salt = base64.urlsafe_b64decode(salt_b64.encode("ascii"))
            expected = base64.urlsafe_b64decode(hash_b64.encode("ascii"))
            actual = hashlib.pbkdf2_hmac(
                "sha256",
                secret.encode("utf-8"),
                salt,
                int(iteration_text),
                dklen=len(expected),
            )
            return hmac.compare_digest(actual, expected)
        except Exception:
            return False

    legacy = hashlib.sha256(secret.encode("utf-8")).hexdigest()
    return hmac.compare_digest(legacy, stored_hash)


def validate_payment_password(pay_password: str) -> None:
    if not _PAY_PASSWORD_RE.fullmatch(pay_password or ""):
        raise ValueError("转账密码必须为 6 位数字")


def is_encrypted_text(value: object) -> bool:
    return isinstance(value, str) and value.startswith(ENC_PREFIX)


@lru_cache(maxsize=16)
def _data_key(config_path: str) -> bytes:
    from common.config import config_load

    cfg = config_load(os.path.abspath(config_path))
    env_key = os.environ.get("BANK_DATA_KEY", "").strip()
    material = [b"bank-data-v1"]
    if env_key:
        material.append(env_key.encode("utf-8"))
    else:
        for rel_path in (cfg.kv_key, cfg.ktgs_key):
            path = cfg.resolve_path(rel_path)
            if os.path.exists(path):
                with open(path, "rb") as f:
                    material.append(f.read())
        material.append(os.path.abspath(config_path).encode("utf-8"))
    return hashlib.sha256(b"::".join(material)).digest()


def encrypt_text(value: str | None, config_path: str) -> str:
    if value is None:
        return ""
    if value == "" or is_encrypted_text(value):
        return value

    cipher = AES.new(_data_key(config_path), AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(value.encode("utf-8"))
    payload = cipher.nonce + tag + ciphertext
    return ENC_PREFIX + base64.urlsafe_b64encode(payload).decode("ascii")


def decrypt_text(value: str | None, config_path: str) -> str:
    if value is None or value == "" or not is_encrypted_text(value):
        return value or ""
    try:
        raw = base64.urlsafe_b64decode(value[len(ENC_PREFIX):].encode("ascii"))
        nonce, tag, ciphertext = raw[:16], raw[16:32], raw[32:]
        cipher = AES.new(_data_key(config_path), AES.MODE_GCM, nonce=nonce)
        return cipher.decrypt_and_verify(ciphertext, tag).decode("utf-8")
    except Exception:
        return value