import argparse
import getpass
import os
import struct
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"CHK1"
VER = 1
HDR_FMT = ">4sB16s8sI"
HDR_SZ = struct.calcsize(HDR_FMT)

TAG_SZ = 16
DEF_CHUNK = 65536


def _kdf(pw: str, salt: bytes) -> bytes:
    # ~0.3-0.5s per run, good enough for quick tests
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(pw.encode())


def _nonce(prefix: bytes, idx: int) -> bytes:
    if idx >= 2**32:
        raise RuntimeError("too many chunks")
    return prefix + struct.pack(">I", idx)


def _aad(hdr: bytes, idx: int) -> bytes:
    # bind header + chunk index so chunks can't be swapped easily
    return hdr + struct.pack(">I", idx)


def encrypt_file(in_path: str, out_path: str, pw: str, chunk_sz: int = DEF_CHUNK):
    salt = os.urandom(16)
    prefix = os.urandom(8)
    key = _kdf(pw, salt)
    gcm = AESGCM(key)

    hdr = struct.pack(HDR_FMT, MAGIC, VER, salt, prefix, chunk_sz)
    tmp = out_path + ".part"

    with open(in_path, "rb") as fin, open(tmp, "wb") as fout:
        fout.write(hdr)
        idx = 0
        while True:
            chunk = fin.read(chunk_sz)
            if not chunk:
                break
            ct = gcm.encrypt(_nonce(prefix, idx), chunk, _aad(hdr, idx))
            fout.write(struct.pack(">I", len(ct)))
            fout.write(ct)
            idx += 1

    os.replace(tmp, out_path)


def decrypt_file(in_path: str, out_path: str, pw: str):
    tmp = out_path + ".dec.tmp"
    with open(in_path, "rb") as fin, open(tmp, "wb") as fout:
        hdr = fin.read(HDR_SZ)
        if len(hdr) != HDR_SZ:
            raise ValueError("bad header")

        magic, ver, salt, prefix, chunk_sz = struct.unpack(HDR_FMT, hdr)
        if magic != MAGIC or ver != VER:
            raise ValueError("unknown format or version")

        key = _kdf(pw, salt)
        gcm = AESGCM(key)

        idx = 0
        while True:
            raw_len = fin.read(4)
            if not raw_len:
                break
            if len(raw_len) < 4:
                raise ValueError("truncated length")

            (ct_len,) = struct.unpack(">I", raw_len)
            if ct_len < TAG_SZ or ct_len > chunk_sz + TAG_SZ:
                raise ValueError("bad chunk length")

            ct = fin.read(ct_len)
            if len(ct) != ct_len:
                raise ValueError("unexpected eof")

            try:
                pt = gcm.decrypt(_nonce(prefix, idx), ct, _aad(hdr, idx))
            except InvalidTag:
                raise ValueError(f"auth failed at chunk {idx}")

            fout.write(pt)
            idx += 1

    os.replace(tmp, out_path)


def main():
    ap = argparse.ArgumentParser(description="streaming file enc/dec")
    sub = ap.add_subparsers(dest="cmd", required=True)

    e = sub.add_parser("enc")
    e.add_argument("src")
    e.add_argument("dst")

    d = sub.add_parser("dec")
    d.add_argument("src")
    d.add_argument("dst")

    args = ap.parse_args()
    pw = os.environ.get("ENC_PW") or getpass.getpass("password: ")

    if args.cmd == "enc":
        encrypt_file(args.src, args.dst, pw)
        print("done.")
    elif args.cmd == "dec":
        decrypt_file(args.src, args.dst, pw)
        print("decrypted ok.")


if __name__ == "__main__":
    main()