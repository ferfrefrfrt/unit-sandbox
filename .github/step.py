"""Fetch sealed input, run it, seal the output. Prints nothing about either.

Sealed = AES-256-CBC (openssl) + HMAC-SHA256 over a context and the ciphertext, so a file cannot be changed or used in another place.
"""
import base64
import gzip
import hashlib
import hmac
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import time
import traceback
import urllib.request

CIPHER = ["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "200000", "-md", "sha256"]


def tag(key_file, context, path, size):
    with open(key_file, "rb") as f:
        key = hmac.new(f.read().strip(), b"tag-1", hashlib.sha256).digest()
    h = hmac.new(key, context.encode() + b"\0", hashlib.sha256)
    with open(path, "rb") as f:
        while size:
            part = f.read(min(size, 1 << 20))
            h.update(part)
            size -= len(part)
    return h.digest()


def seal(key_file, context, source, target):
    subprocess.run([*CIPHER, "-salt", "-pass", "file:" + key_file, "-in", source, "-out", target], check=True, capture_output=True)
    t = tag(key_file, context, target, os.path.getsize(target))
    with open(target, "ab") as f:
        f.write(t)


def unseal(key_file, context, source, target):
    """Checks the tag before anything is decrypted. The source loses its tag."""
    size = os.path.getsize(source) - 32
    with open(source, "rb") as f:
        f.seek(max(size, 0))
        t = f.read()
    if size < 32 or not hmac.compare_digest(t, tag(key_file, context, source, size)):
        raise ValueError("bad seal")
    os.truncate(source, size)
    subprocess.run([*CIPHER, "-d", "-pass", "file:" + key_file, "-in", source, "-out", target], check=True, capture_output=True)


def get(name, path):
    url = "https://github.com/%s/releases/download/d/%s" % (os.environ["GITHUB_REPOSITORY"], name)
    for wait in (5, 20, 60, 0):
        try:
            urllib.request.urlretrieve(url, path)
            return
        except OSError:
            if not wait:
                raise
            time.sleep(wait)


def work(key_file, home, batch, number, manifest):
    os.makedirs(home + "/in")
    sealed, plain = home + "/sealed", home + "/plain"
    with open(sealed, "wb") as f:
        f.write(base64.b64decode(manifest))
    unseal(key_file, "job:" + batch, sealed, plain)
    with gzip.open(plain) as f:
        job = json.load(f)
    for name, real in job["files"].items():
        get(name, sealed)
        unseal(key_file, "in:" + name, sealed, os.path.join(home, "in", os.path.basename(real)))
    os.remove(key_file)     # the program does not need it; main() keeps it in memory
    with open(home + "/program.py", "w") as f:
        f.write(job["programs"][number])
    env = dict(os.environ, JOB_INPUT=home + "/in", JOB_OUT=home + "/out/out.tgz", PIP_BREAK_SYSTEM_PACKAGES="1")
    with open(home + "/out/log.txt", "a") as log:
        subprocess.run([sys.executable, home + "/program.py"], env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log, timeout=job["seconds"])


def main():
    key, manifest = os.environ.pop("K").strip(), os.environ.pop("M")
    batch, number, target = os.environ["ID"], int(os.environ["I"]), sys.argv[1]
    os.umask(0o077)
    home = tempfile.mkdtemp()
    key_file = home + "/key"

    def put_key():
        with open(key_file, "w") as f:
            f.write(key)
    put_key()
    os.makedirs(home + "/out")
    try:
        work(key_file, home, batch, number, manifest)
    except Exception:
        with open(home + "/out/log.txt", "a") as log:     # sealed with the rest; the public log stays empty
            log.write(traceback.format_exc())
    put_key()
    with tarfile.open(home + "/result.tar", "w") as t:
        for name in ("log.txt", "out.tgz"):
            if os.path.exists(os.path.join(home, "out", name)):
                t.add(os.path.join(home, "out", name), name)
    seal(key_file, "out:%s:%d" % (batch, number), home + "/result.tar", target)
    os.remove(key_file)


if __name__ == "__main__":
    try:
        main()
    except BaseException:
        sys.exit("failed")
    print("done")
