"""Local startup password verification for distributed Windows builds.

Only a random-salt scrypt verifier is bundled, never the plaintext password.
This controls normal application startup; it is not copy protection or data encryption.
"""
import base64
import binascii
import hashlib
import hmac
import json
import os
from pathlib import Path
import sys

NAME = "India Cyber Watch"
FILENAME = "startup-lock.json"
MAX_PASSWORD = 512

def _derive(password, salt):
    if not isinstance(password, str) or not 1 <= len(password) <= MAX_PASSWORD:
        raise ValueError("Invalid password length")
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**16, r=8,
                          p=1, maxmem=128*1024*1024, dklen=32)

def make_verifier(password):
    salt = os.urandom(16)
    return {"format": "icw-scrypt-v1", "salt": base64.b64encode(salt).decode("ascii"),
            "verifier": base64.b64encode(_derive(password, salt)).decode("ascii")}

def _values(record):
    if not isinstance(record,dict) or record.get("format") != "icw-scrypt-v1":
        raise ValueError("Invalid startup configuration")
    try:
        salt = base64.b64decode(record["salt"], validate=True)
        expected = base64.b64decode(record["verifier"], validate=True)
    except (KeyError, TypeError, binascii.Error) as exc:
        raise ValueError("Invalid startup configuration") from exc
    if len(salt)!=16 or len(expected)!=32:
        raise ValueError("Invalid startup configuration")
    return salt, expected

def verify_password(password, record):
    salt, expected = _values(record)
    if not isinstance(password, str) or not 1 <= len(password) <= MAX_PASSWORD:
        return False
    return hmac.compare_digest(_derive(password, salt), expected)

def gui_unlock(record):
    import tkinter as tk
    from tkinter import simpledialog, messagebox
    root = tk.Tk()
    root.withdraw()
    try:
        root.attributes("-topmost", True)
        while True:
            password = simpledialog.askstring(
                NAME + " — Unlock",
                "Enter the password to open India Cyber Watch:",
                show="●", parent=root)
            if password is None:
                return False
            if verify_password(password, record):
                return True
            messagebox.showerror(NAME, "Incorrect password. Please try again.", parent=root)
    finally:
        root.destroy()

def _show_configuration_error():
    try:
        import tkinter as tk
        from tkinter import messagebox
        root=tk.Tk()
        root.withdraw()
        try:
            messagebox.showerror(NAME, "The startup lock is missing or damaged. Download the latest official Windows EXE.", parent=root)
        finally:
            root.destroy()
    except Exception:
        pass

def unlock(path: Path, *, password_stdin=False):
    """Fail closed; calling this never modifies the user workspace."""
    try:
        raw=Path(path).read_bytes()
        if len(raw)>2048:
            raise ValueError("Invalid startup configuration")
        record=json.loads(raw)
        _values(record)
    except (OSError, ValueError, TypeError, UnicodeError):
        if not password_stdin:
            _show_configuration_error()
        return False
    if password_stdin:
        # Explicit automation mode also requires the real password; no bypass or env key.
        line=sys.stdin.readline(MAX_PASSWORD+2)
        if not line.endswith("\n") or len(line)>MAX_PASSWORD+1:
            return False
        return verify_password(line.rstrip("\r\n"), record)
    return gui_unlock(record)
