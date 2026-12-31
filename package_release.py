"""Generate the startup lock for a protected Windows EXE.

The release build reads the password from a CI-only secret. Local builders may
use --interactive. The verifier goes under ignored build/ and is embedded in
the EXE by PyInstaller; the password is never printed or written out.
"""
import argparse
import getpass
import json
import os
from pathlib import Path
import secrets
from startup_lock import make_verifier, verify_password

def package(interactive=False):
    password = os.environ.get("ICW_RELEASE_PASSWORD","")
    if interactive:
        password=getpass.getpass("Choose the EXE startup password: ")
        if password != getpass.getpass("Repeat the startup password: "):
            raise SystemExit("The two passwords did not match.")
    if not 8<=len(password)<=512:
        raise SystemExit("A startup password of at least eight characters is required.")
    record=make_verifier(password)
    if not verify_password(password,record) or verify_password(secrets.token_hex(32),record):
        raise SystemExit("Startup password validation failed.")
    path=Path("build/startup-lock.json")
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(record),encoding="utf-8")
    print("Startup lock generated and correct/incorrect password verification passed.")

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--interactive",action="store_true")
    package(parser.parse_args().interactive)
