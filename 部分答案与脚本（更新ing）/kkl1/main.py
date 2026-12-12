import time
import requests
import urllib3
import hashlib

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

BASE = "http://127.0.0.1:8787"
PATH = "/api/kkl1"

TOTAL_PAGES = 100

# 固定前缀（你给的那个 16 字节摘要的 hex）
SIGN_PREFIX = "93d38e677ea86026ee418eb09b8a9bb5"

HEADERS = {
    "User-Agent": "Fatdog/1.0 (Android)",
    "Host": "127.0.0.1:8787",
    "Connection": "Keep-Alive",
    "Accept-Encoding": "gzip",
}


def make_sign(page: int, ts: int) -> str:
    raw = f"page={page}&ts={ts}"
    return hashlib.md5((SIGN_PREFIX + raw).encode("utf-8")).hexdigest()


def make_request(page: int):
    ts = int(time.time())
    sign_val = make_sign(page, ts)
    return {"page": page, "ts": ts, "sign": sign_val}


def main():
    total = 0
    for page in range(1, TOTAL_PAGES + 1):
        params = make_request(page)
        try:
            r = requests.get(
                f"{BASE}{PATH}",
                params=params,
                headers=HEADERS,
                timeout=10,
            )
            data = r.json()
            nums = data["nums"]
            total += sum(nums)
            print(f"[{page:3d}/{TOTAL_PAGES}] status={r.status_code} sum={sum(nums)}")
        except Exception as e:
            resp = getattr(e, "response", None)
            status = resp.status_code if resp is not None else "?"
            body = resp.text[:200] if resp is not None else ""
            print(f"[{page:3d}/{TOTAL_PAGES}] status={status} resp={body} err={type(e).__name__}")
    print("总和:", total)


if __name__ == "__main__":
    main()
    print(hashlib.md5(b"50522").hexdigest())