# -*- coding: utf-8 -*-
# L53 请求脚本：POST /api/l53  FormBody
# 参数：page, ts, enc, aes, sign
#   enc  = nativeEnc(str, 1)  → vp_seal（Feistel, 32 字节块）
#   aes  = nativeEnc(str, 2)  → vp_wrap（AES variant, 16 字节块）
#   sign = nativeSign(str)    → HMAC-MD5, key="Fatdog_hmac_k53"
# 响应如果是 RC4 hex 密文，用 decrypt_response 解密

import binascii
import json
import time

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ---- 三个加密/签名函数（按你的项目路径导入） ----
from FatdogReverse.level53.test  import sub_4350_encrypt   # enc  (a4=1, vp_seal)
from FatdogReverse.level53.test2 import encrypt_page        # aes  (a4=2, vp_wrap)
from FatdogReverse.level53.test3 import sign_page           # sign (HMAC-MD5)

# ---- 响应解密：RC4, key = b"Fatdog_rc4_k53\x00\x00" (16 字节) ----
def rc4_crypt(key: bytes, data: bytes) -> bytes:
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    x = y = 0
    out = bytearray()
    for b in data:
        x = (x + 1) & 0xFF
        y = (y + S[x]) & 0xFF
        S[x], S[y] = S[y], S[x]
        out.append(b ^ S[(S[x] + S[y]) & 0xFF])
    return bytes(out)

def decrypt_response(hex_str: str) -> str:
    key = b"Fatdog_rc4_k53\x00\x00"
    cipher = binascii.unhexlify(hex_str.strip())
    plain = rc4_crypt(key, cipher)
    return plain.decode("utf-8", errors="replace")

# ---- 配置 ----
BASE = "https://127.0.0.1:8443"
PATH = "/api/l53"
TOTAL_PAGES = 100

HEADERS = {
    "User-Agent": "okhttp/4.12.0",
    "Connection": "Keep-Alive",
    "Accept-Encoding": "gzip",
    "Content-Type": "application/x-www-form-urlencoded",
}

def make_params(page: int) -> dict:
    ts = int(time.time())               # Java 是毫秒；若服务端按毫秒校验，改 int(time.time()*1000)
    raw = f"page={page}&ts={ts}"
    return {
        "page": page,
        "ts": ts,
        "enc": sub_4350_encrypt(raw),   # a4=1 → vp_seal
        "aes": encrypt_page(raw),       # a4=2 → vp_wrap
        "sign": sign_page(str(page),ts),         # HMAC-MD5
    }

def parse_response(r: requests.Response) -> dict:
    text = r.text.strip()
    try:
        data = r.json()
    except Exception:
        # 不是 JSON，可能是纯 hex 密文
        try:
            plain = decrypt_response(text)
            return json.loads(plain)
        except Exception:
            raise ValueError(f"无法解析响应: {text[:200]}")

    # 如果 JSON 里有 "d" 字段，说明是加密响应
    if isinstance(data, dict) and "d" in data:
        plain = decrypt_response(data["d"])
        return json.loads(plain)
    return data

def main():
    total = 0
    for page in range(1, TOTAL_PAGES + 1):
        params = make_params(page)
        try:
            r = requests.post(
                f"{BASE}{PATH}",
                data=params,
                headers=HEADERS,
                verify=False,
                timeout=10,
            )
            data = parse_response(r)
            # 解密后的明文结构需要你确认：可能是 {"nums": [...]} 或别的
            nums = data.get("nums") or data.get("data", {}).get("nums") or []
            total += sum(nums)
            print(f"[{page:3d}/{TOTAL_PAGES}] status={r.status_code} nums={len(nums)} sum={sum(nums)}")
        except Exception as e:
            resp = getattr(e, "response", None)
            status = resp.status_code if resp is not None else                                                                                                                                                                                                                                 "?"
            body = resp.text[:200] if resp is not None else ""
            print(f"[{page:3d}/{TOTAL_PAGES}] status={status} resp={body} err={type(e).__name__}: {e}")
    print("总和:", total)
if __name__ == "__main__":
    main()