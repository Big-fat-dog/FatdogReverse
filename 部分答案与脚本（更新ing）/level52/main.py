from FatdogReverse.level52.test import *
import time
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

BASE = "https://127.0.0.1:8443"
PATH = "/api/l52"

TOTAL_PAGES = 100

HEADERS = {
    "User-Agent": "okhttp/4.12.0",
    "Connection": "Keep-Alive",
    "Accept-Encoding": "gzip",
}

def make_request(page: int):
    ts = int(time.time())
    raw = f"page={page}&ts={ts}"
    enc_hex = encrypt_hex(raw)
    sign_val = hmac_md5(raw)
    return {"page": page, "ts": ts, "enc": enc_hex, "sign": sign_val}

def main():
    total = 0
    for page in range(1, TOTAL_PAGES + 1):
        params = make_request(page)
        try:
            r = requests.get(
                f"{BASE}{PATH}",
                params=params,
                headers=HEADERS,
                verify=False,
                timeout=10,
            )
            nums = r.json()["nums"]
            total += sum(nums)
            print(f"[{page:3d}/{TOTAL_PAGES}] status={r.status_code} sum={sum(nums)}")
        except Exception as e:
            status = getattr(e, "response", None)
            status = status.status_code if status is not None else "?"
            body = getattr(e, "response", None)
            body = body.text[:200] if body is not None else ""
            print(f"[{page:3d}/{TOTAL_PAGES}] status={status} resp={body} err={type(e).__name__}")
    print("总和:", total)

if __name__ == "__main__":
    main()