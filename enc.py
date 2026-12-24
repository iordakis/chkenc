import argparse
import getpass
import hashlib  # TODO: was gonna add sha256 sidecar check later, never did
import os
import struct
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

# magic + ver + salt(16) + nonce_prefix(8) + chunk_sz(4)
MAGIC = b"CHK1"
VER = 1
HDR_FMT = ">4sB16s8sI"
HDR_SZ = struct.calcsize(HDR_FMT)

TAG_SZ = 16
DEF_CHUNK = 65536  # 64k seemed fine when testing on a ~400MB archive


def _kdf(pw: str, salt: bytes) -> bytes:
    # n=2**17 takes maybe ~0.3-0.5s here, don't make it too annoying for big batches
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(pw.encode())


def _nonce(prefix: bytes, idx: int) -> bytes:
    if idx >= 2**32:
        raise RuntimeError("too many chunks")  # unlikely to hit this in practice
    return prefix + struct.pack(">I", idx)


def _aad(hdr: bytes, idx: int, is_last: bool) -> bytes:
    # tie header + chunk index + whether this is the last chunk so nobody can chop the tail off
    flag = 1 if is_last else 0
    return hdr + struct.pack(">IB", idx, flag)


def encrypt_file(in_path: str, out_path: str, pw: str, chunk_sz: int = DEF_CHUNK):
    salt = os.urandom(16)
    prefix = os.urandom(8)
    key = _kdf(pw, salt)
    gcm = AESGCM(key)

    hdr = struct.pack(HDR_FMT, MAGIC, VER, salt, prefix, chunk_sz)
    tmp = out_path + ".part"  # small oversight: if two runs hit same out_path at once, .part collides

    with open(in_path, "rb") as fin, open(tmp, "wb") as fout:
        fout.write(hdr)

        idx = 0
        prev = fin.read(chunk_sz)
        # lookahead by 1 chunk so we know if the current chunk is the last one
        while True:
            nxt = fin.read(chunk_sz)
            last = nxt == b""

            ct = gcm.encrypt(_nonce(prefix, idx), prev, _aad(hdr, idx, last))
            fout.write(struct.pack(">I", len(ct)))
            fout.write(ct)

            idx += 1
            if last:
                break
            prev = nxt

    os.replace(tmp, out_path)


def decrypt_file(in_path: str, out_path: str, pw: str):
    tmp = out_path + ".dec.tmp"
    try:
        with open(in_path, "rb") as fin, open(tmp, "wb") as fout:
            hdr = fin.read(HDR_SZ)
            if len(hdr) != HDR_SZ:
                raise ValueError("bad or truncated header")

            magic, ver, salt, prefix, chunk_sz = struct.unpack(HDR_FMT, hdr)
            if magic != MAGIC or ver != VER:
                raise ValueError("unknown file format/version")

            key = _kdf(pw, salt)
            gcm = AESGCM(key)

            idx = 0
            got_end = False

            while True:
                raw_len = fin.read(4)
                if not raw_len:
                    break
                if len(raw_len) < 4:
                    raise ValueError("truncated length field")

                (ct_len,) = struct.unpack(">I", raw_len)
                if ct_len < TAG_SZ or ct_len > chunk_sz + TAG_SZ:
                    raise ValueError("weird chunk length, file probably corrupted")

                ct = fin.read(ct_len)
                if len(ct) != ct_len:
                    raise ValueError("unexpected eof mid-chunk")

                # peek ahead 1 byte to see if there's another frame after this
                peek = fin.read(1)
                is_last = peek == b""
                if not is_last:
                    fin.seek(-1, os.SEEK_CUR)

                try:
                    pt = gcm.decrypt(_nonce(prefix, idx), ct, _aad(hdr, idx, is_last))
                except InvalidTag:
                    raise ValueError(f"auth failed on chunk {idx} (wrong password or tampered)")

                fout.write(pt)
                idx += 1
                if is_last:
                    got_end = True
                    break

            if not got_end:
                raise ValueError("missing final chunk marker")

        os.replace(tmp, out_path)
    except Exception:
        # remove tmp so we don't leave junk behind on failure
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass
        raise


def main():
    ap = argparse.ArgumentParser(description="simple streaming file enc/dec (aes-256-gcm)")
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
