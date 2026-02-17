import os, csv, time, random, secrets, struct, argparse, urllib.parse

try:
    import requests
except ImportError:
    os.system("pip install requests --break-system-packages -q")
    import requests


_P  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_N  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [
    [ 0, 36,  3, 41, 18],
    [ 1, 44, 10, 45,  2],
    [62,  6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39,  8, 14],
]

TARGET_URL  = "https://www.molundra.xyz/api/social-tasks"
REFERER_URL = "https://www.molundra.xyz/apply"
ORIGIN_URL  = "https://www.molundra.xyz"
SAVE_FILE   = "molundra.csv"
PROXY_FILE  = "proxies.txt"

CHROME    = ["141", "142", "143", "144", "145"]
PLATFORMS = [
    ("Windows", "Windows NT 10.0; Win64; x64"),
    ("Linux",   "X11; Linux x86_64"),
    ("macOS",   "Macintosh; Intel Mac OS X 10_15_7"),
]
LANGS = ["en-US,en;q=0.9", "en-US,en;q=0.8", "en-US,en;q=0.7", "en-GB,en;q=0.9,en-US;q=0.8"]
PRIO  = ["u=1, i", "u=0, i", "u=1", "u=2, i"]
ENC   = ["gzip, deflate, br, zstd", "gzip, deflate, br", "gzip, deflate, zstd, br"]


def point_add(P, Q):
    if P is None: return Q
    if Q is None: return P
    (x1, y1), (x2, y2) = P, Q
    if x1 == x2:
        if y1 != y2: return None
        lam = (3 * x1 * x1 * pow(2 * y1, _P - 2, _P)) % _P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, _P - 2, _P)) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def scalar_mult(k, P):
    R, A = None, P
    while k:
        if k & 1: R = point_add(R, A)
        A = point_add(A, A)
        k >>= 1
    return R


def rot64(v, n):
    return ((v << n) | (v >> (64 - n))) & 0xFFFFFFFFFFFFFFFF


def keccak_f(s):
    for rc in _RC:
        C = [s[x][0] ^ s[x][1] ^ s[x][2] ^ s[x][3] ^ s[x][4] for x in range(5)]
        D = [C[(x - 1) % 5] ^ rot64(C[(x + 1) % 5], 1) for x in range(5)]
        s = [[s[x][y] ^ D[x] for y in range(5)] for x in range(5)]
        B = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                B[y][(2 * x + 3 * y) % 5] = rot64(s[x][y], _ROT[x][y])
        s = [[B[x][y] ^ ((~B[(x + 1) % 5][y]) & B[(x + 2) % 5][y])
              for y in range(5)] for x in range(5)]
        s[0][0] ^= rc
    return s


def keccak256(data):
    rate = 136
    msg  = bytearray(data) + b'\x01'
    msg += b'\x00' * (rate - len(msg) % rate)
    msg[-1] |= 0x80
    s = [[0] * 5 for _ in range(5)]
    for bs in range(0, len(msg), rate):
        words = struct.unpack_from('<' + 'Q' * (rate // 8), bytes(msg[bs:bs + rate]))
        idx = 0
        for y in range(5):
            for x in range(5):
                if idx < len(words): s[x][y] ^= words[idx]; idx += 1
        s = keccak_f(s)
    out = b''
    for y in range(5):
        for x in range(5):
            out += struct.pack('<Q', s[x][y])
            if len(out) >= 32: return out[:32]
    return out[:32]


def eip55(h):
    k = keccak256(h.encode()).hex()
    return '0x' + ''.join(
        c.upper() if c.isalpha() and int(k[i], 16) >= 8 else c
        for i, c in enumerate(h)
    )


def gen_wallet():
    while True:
        pk = secrets.token_bytes(32)
        n  = int.from_bytes(pk, 'big')
        if 1 <= n < _N: break
    pub = scalar_mult(n, (_Gx, _Gy))
    pb  = pub[0].to_bytes(32, 'big') + pub[1].to_bytes(32, 'big')
    return {
        'address':     eip55(keccak256(pb)[-20:].hex()),
        'private_key': '0x' + pk.hex(),
    }


def build_headers(addr):
    cv          = random.choice(CHROME)
    pname, uaos = random.choice(PLATFORMS)
    ua = (f"Mozilla/5.0 ({uaos}) AppleWebKit/537.36 "
          f"(KHTML, like Gecko) Chrome/{cv}.0.0.0 Safari/537.36")
    headers = {
        "accept":             "*/*",
        "accept-encoding":    random.choice(ENC),
        "accept-language":    random.choice(LANGS),
        "content-type":       "application/json",
        "origin":             ORIGIN_URL,
        "priority":           random.choice(PRIO),
        "referer":            REFERER_URL,
        "sec-ch-ua":          f'"Not:A-Brand";v="99", "Brave";v="{cv}", "Chromium";v="{cv}"',
        "sec-ch-ua-mobile":   "?0",
        "sec-ch-ua-platform": f'"{pname}"',
        "sec-fetch-dest":     "empty",
        "sec-fetch-mode":     "cors",
        "sec-fetch-site":     "same-origin",
        "sec-gpc":            "1",
        "user-agent":         ua,
    }
    return headers, ua


def submit(wallet, proxy=None):
    headers, ua = build_headers(wallet['address'])
    prx = {"http": proxy, "https": proxy} if proxy else None
    try:
        r = requests.post(
            TARGET_URL, json={"wallet_address": wallet['address']},
            headers=headers, proxies=prx, timeout=30, verify=True,
        )
        ok = r.status_code == 200
        try: ok = ok and r.json().get("success", False)
        except Exception: pass
        return {"ok": ok, "ua": ua, "err": None}
    except requests.exceptions.RequestException as e:
        return {"ok": False, "ua": ua, "err": str(e)}


def load_proxies(filepath):
    if not os.path.exists(filepath):
        return []
    out = []
    with open(filepath, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                if not line.startswith(("http://", "https://", "socks5://", "socks4://")):
                    line = "http://" + line
                out.append(line)
    return out


def save(filepath, wallet, status):
    exists = os.path.exists(filepath)
    with open(filepath, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["private_key", "address", "status"])
        if not exists: w.writeheader()
        w.writerow({
            "private_key": wallet["private_key"],
            "address":     wallet["address"],
            "status":      status,
        })


def load_done(filepath):
    done = set()
    if os.path.exists(filepath):
        with open(filepath, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                done.add(row.get("address", "").strip())
    return done


def run(count=None, proxy_file=None, delay_min=1.0, delay_max=3.0, output=SAVE_FILE):
    os.system("cls" if os.name == "nt" else "clear")

    if proxy_file is None:
        auto = os.path.join(os.path.dirname(os.path.abspath(__file__)), PROXY_FILE)
        proxy_file = auto if os.path.exists(auto) else None

    proxies = load_proxies(proxy_file) if proxy_file else []

    if count is None:
        count = len(proxies) if proxies else 1

    done     = load_done(output)
    ok_cnt   = 0
    fail_cnt = 0
    line     = "─" * 64

    print(f"\n{line}")
    print(f"  Molundra Waitlist  |  {count} akun")
    print(f"  Proxy   : {len(proxies)} loaded  <-  {proxy_file}" if proxies else "  Proxy   : direct")
    print(f"  Output  : {output}")
    print(f"{line}\n")

    for i in range(1, count + 1):
        for _ in range(20):
            wallet = gen_wallet()
            if wallet["address"] not in done: break
        done.add(wallet["address"])

        proxy = proxies[(i - 1) % len(proxies)] if proxies else None

        if proxy:
            p  = urllib.parse.urlparse(proxy)
            ip = f"{p.hostname}:{p.port}"
        else:
            ip = "direct"

        res    = submit(wallet, proxy=proxy)
        status = "SUCCESS" if res["ok"] else "FAIL"

        if res["ok"]: ok_cnt += 1
        else:         fail_cnt += 1

        print(f"  [{i}/{count}]")
        print(f"  Address    : {wallet['address']}")
        print(f"  IP / Proxy : {ip}")
        print(f"  User-Agent : {res['ua']}")
        print(f"  Status     : {status}" + (f"  ({res['err']})" if res["err"] else ""))
        print()

        save(output, wallet, status)

        if i < count:
            sl = random.uniform(delay_min, delay_max)
            print(f"  waiting {sl:.1f}s...\n")
            time.sleep(sl)

    print(line)
    print(f"  Selesai  |  OK: {ok_cnt}  FAIL: {fail_cnt}  |  {output}")
    print(line + "\n")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Molundra Waitlist Auto-Joiner")
    ap.add_argument("-n",          type=int,   default=None, help="Jumlah akun")
    ap.add_argument("-p",          type=str,   default=None, metavar="FILE")
    ap.add_argument("--delay-min", type=float, default=1.0)
    ap.add_argument("--delay-max", type=float, default=3.0)
    ap.add_argument("-o",          type=str,   default=SAVE_FILE, metavar="FILE")
    args = ap.parse_args()
    run(args.n, args.p, args.delay_min, args.delay_max, args.o)
