# -*- coding: utf-8 -*-
import hmac
import hashlib

def hmac_md5_hex(key: bytes, msg: bytes) -> str:
    """标准 HMAC-MD5，返回小写 hex。"""
    return hmac.new(key, msg, hashlib.md5).hexdigest()

def sign_page(page: str, ts: int) -> str:
    """
    按 sub_477C 的逻辑对查询串做 HMAC-MD5 签名。
    key = b"Fatdog_hmac_" + b"k53" = b"Fatdog_hmac_k53"
    msg = f"page={page}&ts={ts}"
    """
    key = b"Fatdog_hmac_k53"
    msg = f"page={page}&ts={ts}".encode("utf-8")
    return hmac_md5_hex(key, msg)

if __name__ == '__main__':
    sig = sign_page("1", 1796525445)
    print(sig)  # 94977e9fe32c0491a8a07709dc5225fb
    assert sig == "94977e9fe32c0491a8a07709dc5225fb"