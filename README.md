# chkenc

Small streaming file encryptor using AES-256-GCM in chunks + Scrypt.

I wrote this because loading big files into memory just to encrypt them is annoying, and plain AES-GCM without chunk sequence/end markers lets someone truncate a file or swap chunks without a basic check catching it.

## How it works (roughly)
- Derives a 32-byte key with Scrypt (`n=2**17`, `r=8`, `p=1`) and a random 16-byte salt.
- Uses an 8-byte random prefix + 4-byte chunk counter for the 96-bit GCM nonce.
- Passes `header + chunk_index + last_chunk_flag` into GCM AAD so reordering chunks or cutting off the end breaks decryption.
- Writes to a temp file and renames on success.

## Usage

```bash
python enc.py enc archive.tar archive.tar.enc
python enc.py dec archive.tar.enc restored.tar
