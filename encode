#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Re-encrypt a plaintext VFS index JSON back to the game's on-disk format."""
import base64, json, sys, os

KEY = b"Assets/Beyond/DynamicAssets/Gameplay/UI/Fonts/"

def encrypt_plain(plain: bytes) -> bytes:
    out = bytes((plain[i] + KEY[i % len(KEY)]) & 0xFF for i in range(len(plain)))
    return base64.b64encode(out)

def encrypt_file(src_json: str, dst: str):
    with open(src_json, "r", encoding="utf-8") as f:
        obj = json.load(f)
    plain = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    with open(dst, "wb") as f:
        f.write(encrypt_plain(plain))
    print(f"wrote {dst} ({os.path.getsize(dst)} bytes)")

if __name__ == "__main__":
    encrypt_file(sys.argv[1], sys.argv[2])
