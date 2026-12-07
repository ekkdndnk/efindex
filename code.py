#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Endfield VFS index (index_main.json / index_initial.json) decoder.

Format:  file = Base64( B ),  B[i] = ( P[i] + KEY[i % 46] ) & 0xFF
         P = UTF-8 JSON
"""
import base64, json, sys, os

KEY = b"Assets/Beyond/DynamicAssets/Gameplay/UI/Fonts/"

def decrypt_bytes(raw: bytes) -> bytes:
    data = base64.b64decode(raw.strip())
    return bytes((data[i] - KEY[i % len(KEY)]) & 0xFF for i in range(len(data)))

def decrypt_file(path: str):
    with open(path, "rb") as f:
        text = decrypt_bytes(f.read()).decode("utf-8")
    return json.loads(text)

if __name__ == "__main__":
    args = sys.argv[1:] or ["index_main.json", "index_initial.json"]
    base = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "Endfield_Data", "StreamingAssets")
    for name in args:
        p = name if os.path.exists(name) else os.path.join(base, os.path.basename(name))
        obj = decrypt_file(p)
        out = os.path.splitext(p)[0] + ".dec.json"
        with open(out, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=1)
        print(f"{p}: files={len(obj.get('files', []))} version={obj.get('version')} "
              f"reboot={obj.get('rebootVersion')} isInitial={obj.get('isInitial')} -> {out}")
        print("  types:", obj.get("types"))
