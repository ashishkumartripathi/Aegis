"""Deliberately vulnerable authentication helpers (CodeGuard AI fixture)."""

import hashlib
import hmac
import sqlite3

# VULN-04: hardcoded AWS access key committed to source
AWS_ACCESS_KEY_ID = "AKIAZ7Q4WJ3XK9LMNPQR"

# VULN-05: hardcoded API token
PAYMENT_API_TOKEN = "ghp_16C7e42F292c6912E7710c838347Ae178B4a"

# VULN-06: hardcoded database password
DB_PASSWORD = "SuperSecretProdPassword123"


def hash_password(password: str) -> str:
    # VULN-07: unsalted MD5 is broken for password storage
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def check_login(connection: sqlite3.Connection, username: str, password: str) -> bool:
    cursor = connection.cursor()
    # VULN-08: SQL injection through string concatenation
    cursor.execute("SELECT password_hash FROM users WHERE username = '" + username + "'")
    row = cursor.fetchone()
    if row is None:
        return False
    return hmac.compare_digest(row[0], hash_password(password))
