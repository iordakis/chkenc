import os
import struct
import tempfile
import unittest

from enc import HDR_SZ, decrypt_file, encrypt_file


class BasicTests(unittest.TestCase):
    def test_roundtrip_odd_sizes(self):
        pw = "testpw123"
        with tempfile.TemporaryDirectory() as d:
            for sz in [0, 1, 17, 65536, 65537, 150000]:
                src = os.path.join(d, f"in_{sz}.bin")
                enc = os.path.join(d, f"out_{sz}.bin")
                dec = os.path.join(d, f"back_{sz}.bin")
                with open(src, "wb") as f:
                    f.write(os.urandom(sz))

                encrypt_file(src, enc, pw, chunk_sz=65536)
                decrypt_file(enc, dec, pw)

                with open(src, "rb") as f1, open(dec, "rb") as f2:
                    self.assertEqual(f1.read(), f2.read())

    def test_bad_pw(self):
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "a.txt")
            enc = os.path.join(d, "a.enc")
            dec = os.path.join(d, "a.out")
            with open(src, "wb") as f:
                f.write(b"hello world")

            encrypt_file(src, enc, "right")
            with self.assertRaises(ValueError):
                decrypt_file(enc, dec, "wrong")

    def test_chopped_file_fails(self):
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "big.bin")
            enc = os.path.join(d, "big.enc")
            chopped = os.path.join(d, "chopped.enc")
            with open(src, "wb") as f:
                f.write(os.urandom(200000))

            encrypt_file(src, enc, "pw", chunk_sz=65536)
            with open(enc, "rb") as f:
                data = f.read()

            # cut off the last ~100 bytes so final chunk / tag is missing
            with open(chopped, "wb") as f:
                f.write(data[:-100])

            with self.assertRaises(ValueError):
                decrypt_file(chopped, os.path.join(d, "out.bin"), "pw")

    def test_swapped_chunks_fail(self):
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "chunks.bin")
            enc = os.path.join(d, "chunks.enc")
            swapped = os.path.join(d, "swapped.enc")
            with open(src, "wb") as f:
                f.write(os.urandom(140000))  # 3 chunks at 64k

            encrypt_file(src, enc, "pw", chunk_sz=65536)
            with open(enc, "rb") as f:
                raw = f.read()

            hdr = raw[:HDR_SZ]
            pos = HDR_SZ
            frames = []
            while pos < len(raw):
                (ln,) = struct.unpack(">I", raw[pos : pos + 4])
                frames.append(raw[pos : pos + 4 + ln])
                pos += 4 + ln

            rebuilt = hdr + frames[1] + frames[0] + b"".join(frames[2:])
            with open(swapped, "wb") as f:
                f.write(rebuilt)

            with self.assertRaises(ValueError):
                decrypt_file(swapped, os.path.join(d, "out.bin"), "pw")


if __name__ == "__main__":
    unittest.main()
