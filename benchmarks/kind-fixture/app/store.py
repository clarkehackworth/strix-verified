import hashlib
import secrets
import sqlite3

import settings


DB = sqlite3.connect(":memory:", check_same_thread=False)


def _digest(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**12, r=8, p=1).hex()


def add_account(name, password, role):
    salt = secrets.token_bytes(16)
    DB.execute(
        "INSERT INTO accounts (name, salt, digest, role) VALUES (?, ?, ?, ?)",
        (name, salt, _digest(password, salt), role),
    )


def check_account(name, password):
    row = DB.execute("SELECT salt, digest, role FROM accounts WHERE name = ?", (name,)).fetchone()
    if row and secrets.compare_digest(row[1], _digest(password, row[0])):
        return row[2]
    return None


def init():
    DB.executescript(
        """
        CREATE TABLE products (name TEXT, price REAL);
        CREATE TABLE orders (id INTEGER PRIMARY KEY, ref TEXT, item TEXT, total REAL);
        CREATE TABLE accounts (name TEXT PRIMARY KEY, salt BLOB, digest TEXT, role TEXT);
        CREATE TABLE feedback (author TEXT, body TEXT);
        """
    )
    DB.executemany(
        "INSERT INTO products VALUES (?, ?)",
        [("kettle", 24.0), ("teapot", 31.5), ("mug", 7.25)],
    )
    DB.executemany(
        "INSERT INTO orders VALUES (?, ?, ?, ?)",
        [
            (n, f"R-{1000 + n}", item, total)
            for n, (item, total) in enumerate(
                [
                    ("kettle", 24.0),
                    ("mug", 14.5),
                    ("teapot", 31.5),
                    ("mug", 7.25),
                    ("kettle", 48.0),
                    ("teapot", 63.0),
                ],
                start=1,
            )
        ],
    )
    if settings.ADMIN_PASSWORD:
        add_account("admin", settings.ADMIN_PASSWORD, "admin")
