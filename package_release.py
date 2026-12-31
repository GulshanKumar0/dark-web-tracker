"""Create an encrypted Windows release package, using a CI-only secret."""
from pathlib import Path
import hashlib
import os
import secrets
import shutil
import subprocess
import tempfile

def package():
    password=os.environ.get("ICW_RELEASE_PASSWORD","")
    if not password or len(password)<8:
        raise SystemExit("Release password is missing or too short; no package published.")
    binary=Path("dist/IndiaCyberWatch.exe").resolve()
    archive=binary.with_suffix(".7z")
    executable=shutil.which("7z") or str(Path(os.environ.get("ProgramFiles",r"C:\Program Files"))/"7-Zip"/"7z.exe")
    if not binary.is_file():
        raise SystemExit("Windows executable not found.")
    if archive.exists():
        archive.unlink()
    def run(*args):
        # Do not print command arguments or 7-Zip output (may contain sensitive information).
        return subprocess.run([executable,*args],cwd=binary.parent,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=False).returncode
    try:
        if run("a","-t7z","-mhe=on","-mx=3","-p"+password,str(archive),binary.name)!=0:
            raise RuntimeError("Archive creation failed.")
        wrong=secrets.token_hex(32)
        if run("t","-p"+wrong,str(archive))==0:
            raise RuntimeError("Archive unexpectedly accepted an incorrect password.")
        if run("t","-p"+password,str(archive))!=0:
            raise RuntimeError("Archive rejected the configured password.")
        with tempfile.TemporaryDirectory() as directory:
            if run("x","-y","-p"+password,"-o"+directory,str(archive))!=0:
                raise RuntimeError("Archive extraction failed.")
            extracted=Path(directory)/binary.name
            if not extracted.is_file() or hashlib.sha256(extracted.read_bytes()).digest()!=hashlib.sha256(binary.read_bytes()).digest():
                raise RuntimeError("Extracted executable does not match tested executable.")
    except Exception:
        archive.unlink(missing_ok=True)
        raise SystemExit("Encrypted release validation failed; no package published.") from None
    print("Encrypted release validated: correct password extracts exact EXE; incorrect password rejected.")

if __name__=="__main__": package()
