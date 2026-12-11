"""
Settings Repository - Retrieve user API keys and settings

Uses the shared ConnectionManager pool instead of creating one-off
connections to prevent connection exhaustion (H-29).
"""

import base64
import logging

from cryptography.fernet import Fernet

from config.settings_key import resolve_settings_key
from database.connection import db_cursor

logger = logging.getLogger(__name__)

_SETTINGS_ENCRYPTION_KEY = None


def _get_cipher() -> Fernet:
    """Return the settings cipher, or raise when no persistent key exists.

    There is deliberately no ephemeral fallback: encrypting under a key that
    disappears at process exit silently orphans the database values on the
    next restart. Callers translate the failure into a refused operation.
    """
    global _SETTINGS_ENCRYPTION_KEY
    if _SETTINGS_ENCRYPTION_KEY is None:
        key = resolve_settings_key()
        if not key:
            raise RuntimeError(
                "No persistent settings encryption key is available. Set "
                "SETTINGS_ENCRYPTION_KEY or make the Argus data directory "
                "writable; refusing to encrypt or decrypt settings without one."
            )
        _SETTINGS_ENCRYPTION_KEY = key.encode()
    return Fernet(_SETTINGS_ENCRYPTION_KEY)


def _looks_encrypted(value: str) -> bool:
    """True when ``value`` is structurally a Fernet token.

    Fernet tokens are base64url of a payload whose first byte is 0x80 (version).
    Used to tell legacy plaintext (safe to return as-is) apart from ciphertext
    that cannot be decrypted with the current key (must not be treated as
    plaintext).
    """
    try:
        raw = base64.urlsafe_b64decode(value.encode())
    except Exception:
        return False
    return bool(raw) and raw[0] == 0x80


def _encrypt(value: str) -> str:
    """Encrypt ``value``; raise on failure so the caller never stores plaintext."""
    return _get_cipher().encrypt(value.encode()).decode()


def _decrypt(value: str) -> str:
    """Decrypt ``value``.

    Legacy plaintext values (not Fernet tokens) are returned unchanged, which
    keeps installations written by the old plaintext fallback readable. A value
    that is a Fernet token but cannot be decrypted raises: returning the
    ciphertext as if it were the secret would be worse than failing.
    """
    try:
        return _get_cipher().decrypt(value.encode()).decode()
    except RuntimeError:
        raise
    except Exception as exc:
        if _looks_encrypted(value):
            raise RuntimeError(
                "Stored setting could not be decrypted with the current "
                "settings encryption key. Restore the original key rather "
                "than generating a new one; the data is otherwise lost."
            ) from exc
        logger.debug("Returning non-Fernet setting value unchanged (legacy plaintext)")
        return value


class SettingsRepository:
    """Repository for user settings and API keys

    Uses the shared ConnectionManager pool for all operations to prevent
    connection exhaustion (H-29).
    """

    def get_user_setting(self, user_email: str, key: str) -> str | None:
        """
        Get a specific setting for a user.

        Args:
            user_email: User's email address
            key: Setting key (e.g., 'openai_api_key', 'opencode_api_key')

        Returns:
            Setting value or None if not found
        """
        try:
            with db_cursor() as cursor:
                # user_settings has user_id (TEXT UNIQUE) and settings (JSONB)
                cursor.execute(
                    "SELECT settings->>%s FROM user_settings WHERE user_id = %s",
                    (key, user_email),
                )
                row = cursor.fetchone()
                value: str | None = row[0] if row else None
                return _decrypt(value) if value else None
        except Exception as e:
            logger.error("Failed to get user setting: %s", e)
            return None

    def get_user_settings(self, user_email: str) -> dict[str, str]:
        """
        Get all settings for a user.

        Args:
            user_email: User's email address

        Returns:
            Dictionary of settings
        """
        try:
            with db_cursor() as cursor:
                # user_settings has user_id (TEXT UNIQUE) and settings (JSONB)
                cursor.execute(
                    "SELECT settings FROM user_settings WHERE user_id = %s",
                    (user_email,),
                )
                row = cursor.fetchone()
                settings_json = row[0] if row else {}
                # Return decrypted values for known keys
                result = {}
                for k, v in settings_json.items():
                    if isinstance(v, str):
                        result[k] = _decrypt(v)
                    else:
                        result[k] = str(v)
                return result
        except Exception as e:
            logger.error("Failed to get user settings: %s", e)
            return {}

    def set_user_setting(self, user_email: str, key: str, value: str) -> bool:
        """
        Set a setting for a user.

        Args:
            user_email: User's email address
            key: Setting key
            value: Setting value

        Returns:
            True if successful
        """
        try:
            with db_cursor(commit=True) as cursor:
                # user_settings has user_id (TEXT UNIQUE) and settings (JSONB)
                cursor.execute(
                    """
                    INSERT INTO user_settings (user_id, settings)
                    VALUES (%s, jsonb_build_object(%s, to_jsonb(%s)))
                    ON CONFLICT (user_id)
                    DO UPDATE SET settings = user_settings.settings || jsonb_build_object(%s, to_jsonb(%s)),
                        updated_at = CURRENT_TIMESTAMP
                """,
                    (user_email, key, _encrypt(value), key, _encrypt(value)),
                )
                return True
        except Exception as e:
            logger.error("Failed to set user setting: %s", e)
            return False

    def delete_user_setting(self, user_email: str, key: str) -> bool:
        """
        Delete a setting for a user.

        Args:
            user_email: User's email address
            key: Setting key

        Returns:
            True if successful
        """
        try:
            with db_cursor(commit=True) as cursor:
                # user_settings has user_id (TEXT UNIQUE) and settings (JSONB)
                cursor.execute(
                    "UPDATE user_settings SET settings = settings - %s WHERE user_id = %s",
                    (key, user_email),
                )
                return True
        except Exception as e:
            logger.error("Failed to delete user setting: %s", e)
            return False


# Convenience function
def get_user_api_keys(user_email: str) -> dict[str, str | None]:
    """
    Get all API keys for a user.

    Args:
        user_email: User's email address

    Returns:
        Dictionary with 'openai_api_key' and 'opencode_api_key'.
        Missing keys are None (not empty string) so callers can
        distinguish "unset" from "set to empty".
    """
    repo = SettingsRepository()
    settings = repo.get_user_settings(user_email)

    return {
        "openai_api_key": settings.get("openai_api_key"),
        "opencode_api_key": settings.get("opencode_api_key"),
    }
