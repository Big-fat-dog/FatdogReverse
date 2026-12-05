import hashlib
import hmac
def hmac_md5(message):
   key = bytes("Fatdog_snow_key!", 'utf-8')
   message = bytes(message, 'utf-8')
   return hmac.new(key, message, hashlib.md5).hexdigest()

message = "page=1&ts=1796298302"
encrypted_message = hmac_md5(message)
print("加密后的消息：", encrypted_message)

MASK32 = 0xFFFFFFFF

# ---------------------------------------------------------------- 标准参数（仅作对照自检）
STD_SBOX = [
    0xD6, 0x90, 0xE9, 0xFE, 0xCC, 0xE1, 0x3D, 0xB7, 0x16, 0xB6, 0x14, 0xC2, 0x28, 0xFB, 0x2C, 0x05,
    0x2B, 0x67, 0x9A, 0x76, 0x2A, 0xBE, 0x04, 0xC3, 0xAA, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
    0x9C, 0x42, 0x50, 0xF4, 0x91, 0xEF, 0x98, 0x7A, 0x33, 0x54, 0x0B, 0x43, 0xED, 0xCF, 0xAC, 0x62,
    0xE4, 0xB3, 0x1C, 0xA9, 0xC9, 0x08, 0xE8, 0x95, 0x80, 0xDF, 0x94, 0xFA, 0x75, 0x8F, 0x3F, 0xA6,
    0x47, 0x07, 0xA7, 0xFC, 0xF3, 0x73, 0x17, 0xBA, 0x83, 0x59, 0x3C, 0x19, 0xE6, 0x85, 0x4F, 0xA8,
    0x68, 0x6B, 0x81, 0xB2, 0x71, 0x64, 0xDA, 0x8B, 0xF8, 0xEB, 0x0F, 0x4B, 0x70, 0x56, 0x9D, 0x35,
    0x1E, 0x24, 0x0E, 0x5E, 0x63, 0x58, 0xD1, 0xA2, 0x25, 0x22, 0x7C, 0x3B, 0x01, 0x21, 0x78, 0x87,
    0xD4, 0x00, 0x46, 0x57, 0x9F, 0xD3, 0x27, 0x52, 0x4C, 0x36, 0x02, 0xE7, 0xA0, 0xC4, 0xC8, 0x9E,
    0xEA, 0xBF, 0x8A, 0xD2, 0x40, 0xC7, 0x38, 0xB5, 0xA3, 0xF7, 0xF2, 0xCE, 0xF9, 0x61, 0x15, 0xA1,
    0xE0, 0xAE, 0x5D, 0xA4, 0x9B, 0x34, 0x1A, 0x55, 0xAD, 0x93, 0x32, 0x30, 0xF5, 0x8C, 0xB1, 0xE3,
    0x1D, 0xF6, 0xE2, 0x2E, 0x82, 0x66, 0xCA, 0x60, 0xC0, 0x29, 0x23, 0xAB, 0x0D, 0x53, 0x4E, 0x6F,
    0xD5, 0xDB, 0x37, 0x45, 0xDE, 0xFD, 0x8E, 0x2F, 0x03, 0xFF, 0x6A, 0x72, 0x6D, 0x6C, 0x5B, 0x51,
    0x8D, 0x1B, 0xAF, 0x92, 0xBB, 0xDD, 0xBC, 0x7F, 0x11, 0xD9, 0x5C, 0x41, 0x1F, 0x10, 0x5A, 0xD8,
    0x0A, 0xC1, 0x31, 0x88, 0xA5, 0xCD, 0x7B, 0xBD, 0x2D, 0x74, 0xD0, 0x12, 0xB8, 0xE5, 0xB4, 0xB0,
    0x89, 0x69, 0x97, 0x4A, 0x0C, 0x96, 0x77, 0x7E, 0x65, 0xB9, 0xF1, 0x09, 0xC5, 0x6E, 0xC6, 0x84,
    0x18, 0xF0, 0x7D, 0xEC, 0x3A, 0xDC, 0x4D, 0x20, 0x79, 0xEE, 0x5F, 0x3E, 0xD7, 0xCB, 0x39, 0x48,
]
STD_FK = [0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC]
STD_CK = [
    0x00070E15, 0x1C232A31, 0x383F464D, 0x545B6269,
    0x70777E85, 0x8C939AA1, 0xA8AFB6BD, 0xC4CBD2D9,
    0xE0E7EEF5, 0xFC030A11, 0x181F262D, 0x343B4249,
    0x50575E65, 0x6C737A81, 0x888F969D, 0xA4ABB2B9,
    0xC0C7CED5, 0xDCE3EAF1, 0xF8FF060D, 0x141B2229,
    0x30373E45, 0x4C535A61, 0x686F767D, 0x848B9299,
    0xA0A7AEB5, 0xBCC3CAD1, 0xD8DFE6ED, 0xF4FB0209,
    0x10171E25, 0x2C333A41, 0x484F565D, 0x646B7279,
]

# ---------------------------------------------------------------- 魔改参数（目标二进制实际使用）
SBOX_MAGIC = list(STD_SBOX)
SBOX_MAGIC[0x3A] = 0x7F
SBOX_MAGIC[0x7F] = 0x3A
SBOX_MAGIC[0xB2] = 0xE8
SBOX_MAGIC[0xE8] = 0xB2

FK_MAGIC = list(STD_FK)
FK_MAGIC[1] ^= 0x12345678          # -> 0x449E6528
FK_MAGIC[3] ^= 0x9ABCDEF0          # -> 0x28CCFC2C

# CK 等价写法（与逆向 .rodata 提取到的 128 字节小端拼字结果完全相同）：标准 CK 循环左移 1 位
CK_MAGIC = [((c << 1) | (c >> 31)) & MASK32 for c in STD_CK]

PARAMS_MAGIC = (SBOX_MAGIC, FK_MAGIC, CK_MAGIC)
PARAMS_STD = (STD_SBOX, STD_FK, STD_CK)

DEFAULT_KEY = b'Fatdog_snow_sm4_'


# ---------------------------------------------------------------- 基础变换
def rotl(x, n):
    return ((x << n) | (x >> (32 - n))) & MASK32


def tau(x, sbox):
    """S 盒层：32 位拆 4 字节分别查表。原脚本缺的就是这一层。"""
    return ((sbox[(x >> 24) & 0xFF] << 24) |
            (sbox[(x >> 16) & 0xFF] << 16) |
            (sbox[(x >> 8) & 0xFF] << 8) |
            sbox[x & 0xFF])


def lin_L(b):
    return (b ^ rotl(b, 2) ^ rotl(b, 10) ^ rotl(b, 18) ^ rotl(b, 24)) & MASK32


def lin_L_prime(b):
    return (b ^ rotl(b, 13) ^ rotl(b, 23)) & MASK32


def T(x, sbox):
    return lin_L(tau(x, sbox))


def T_prime(x, sbox):
    return lin_L_prime(tau(x, sbox))


def _be_words(buf):
    return [int.from_bytes(buf[i:i + 4], 'big') for i in range(0, len(buf), 4)]


# ---------------------------------------------------------------- 密钥扩展
def key_expand(key, params=PARAMS_MAGIC):
    sbox, fk, ck = params
    if len(key) != 16:
        raise ValueError('key 必须为 16 字节，当前 %d 字节' % len(key))
    mk = _be_words(key)
    K = [mk[i] ^ fk[i] for i in range(4)]
    rk = []
    for i in range(32):
        nxt = (K[i] ^ T_prime(K[i + 1] ^ K[i + 2] ^ K[i + 3] ^ ck[i], sbox)) & MASK32
        K.append(nxt)
        rk.append(nxt)
    return rk


# ---------------------------------------------------------------- 单块加解密
def encrypt_block(block, rk, sbox=SBOX_MAGIC):
    if len(block) != 16:
        raise ValueError('分组必须为 16 字节')
    X = _be_words(block)
    for i in range(32):
        X.append((X[i] ^ T(X[i + 1] ^ X[i + 2] ^ X[i + 3] ^ rk[i], sbox)) & MASK32)
    return b''.join(X[35 - i].to_bytes(4, 'big') for i in range(4))


def decrypt_block(block, rk, sbox=SBOX_MAGIC):
    """解密：轮密钥逆序，其余与加密完全一致。"""
    return encrypt_block(block, rk[::-1], sbox)


# ---------------------------------------------------------------- 填充
def pkcs7_pad(data, block=16):
    pad = block - (len(data) % block)
    return data + bytes([pad]) * pad


def pkcs7_unpad(data, block=16):
    if not data or len(data) % block != 0:
        raise ValueError('密文长度不是分组长度整数倍，无法去填充')
    pad = data[-1]
    if pad < 1 or pad > block or data[-pad:] != bytes([pad]) * pad:
        raise ValueError('PKCS#7 填充校验失败，可能密钥或分组模式不对')
    return data[:-pad]


# ---------------------------------------------------------------- ECB / CBC
def encrypt_hex(plaintext, key=DEFAULT_KEY, mode='ecb', iv=b'\x00' * 16, params=PARAMS_MAGIC):
    sbox = params[0]
    rk = key_expand(key, params)
    data = pkcs7_pad(plaintext.encode('utf-8') if isinstance(plaintext, str) else plaintext)
    out = b''
    prev = iv if isinstance(iv, bytes) else bytes(iv)
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        if mode == 'cbc':
            blk = bytes(a ^ b for a, b in zip(blk, prev))
        blk = encrypt_block(blk, rk, sbox)
        out += blk
        prev = blk
    return out.hex()


def decrypt_hex(ciphertext_hex, key=DEFAULT_KEY, mode='ecb', iv=b'\x00' * 16, params=PARAMS_MAGIC):
    sbox = params[0]
    rk = key_expand(key, params)
    data = bytes.fromhex(ciphertext_hex)
    prev = iv if isinstance(iv, bytes) else bytes(iv)
    out = b''
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        dec = bytes(a ^ b for a, b in zip(decrypt_block(blk, rk, sbox), prev)) if mode == 'cbc' \
            else decrypt_block(blk, rk, sbox)
        out += dec
        prev = blk
    return pkcs7_unpad(out)


# ---------------------------------------------------------------- 自检
def selftest(verbose=True):
    problems = []

    # 1 魔改点位置与数量
    diff = [i for i in range(256) if SBOX_MAGIC[i] != STD_SBOX[i]]
    if sorted(diff) != [0x3A, 0x7F, 0xB2, 0xE8]:
        problems.append('S 盒差异下标异常: %s' % [hex(i) for i in diff])
    expect = {0x3A: 0x7F, 0x7F: 0x3A, 0xB2: 0xE8, 0xE8: 0xB2}
    for k, v in expect.items():
        if SBOX_MAGIC[k] != v:
            problems.append('S 盒 0x%02X 应为 0x%02X，实际 0x%02X' % (k, v, SBOX_MAGIC[k]))

    # 2 FK 掩码
    if FK_MAGIC[1] != (STD_FK[1] ^ 0x12345678) or FK_MAGIC[3] != (STD_FK[3] ^ 0x9ABCDEF0):
        problems.append('FK 掩码不匹配')
    if FK_MAGIC != [0xA3B1BAC6, 0x449E6528, 0x677D9197, 0x28CCFC2C]:
        problems.append('FK 实际值异常: %s' % [hex(x) for x in FK_MAGIC])

    # 3 CK = 标准 CK 左移 1 位
    if CK_MAGIC != [rotl(c, 1) for c in STD_CK]:
        problems.append('CK 与 rotl(标准CK,1) 不一致')

    # 4 标准 SM4 官方向量，证明轮结构未被魔改
    std_vec_key = bytes.fromhex('0123456789abcdeffedcba9876543210')
    std_rk = key_expand(std_vec_key, PARAMS_STD)
    std_ct = encrypt_block(bytes.fromhex('0123456789abcdeffedcba9876543210'), std_rk, STD_SBOX).hex()
    if std_ct != '681edf34d206965e86b3e94f536e4246':
        problems.append('标准 SM4 官方向量不匹配，得到 %s' % std_ct)

    # 5 密钥扩展首末子密钥（目标二进制实际值）
    rk = key_expand(DEFAULT_KEY)
    if rk[0] != 0x9FF327AB or rk[31] != 0xDCFCCFA7:
        problems.append('子密钥异常 rk[0]=%08X rk[31]=%08X' % (rk[0], rk[31]))

    # 6 目标样本密文
    sample = 'page=1&ts=1796298302'
    ct = encrypt_hex(sample)
    if ct != ('6b32cd6621facac731fe99fea4c717e6'
              '3a4314a0b6ba964e6f189f107edcb24e'):
        problems.append('样本密文不匹配，得到 %s' % ct)

    # 7 加解密往返
    for text in ['page=1&ts=1796298302', '', 'x' * 16, '中文参数值&flag=1', 'a' * 99]:
        if decrypt_hex(encrypt_hex(text)) != text.encode('utf-8'):
            problems.append('ECB 往返失败: %r' % text[:20])
        if decrypt_hex(encrypt_hex(text, mode='cbc'), mode='cbc') != text.encode('utf-8'):
            problems.append('CBC 往返失败: %r' % text[:20])

    # 8 CBC 首块异或性质：iv 改变必须影响全部后续块
    iv_a = encrypt_hex('page=1&ts=1796298302', mode='cbc', iv=bytes(16))
    iv_b = encrypt_hex('page=1&ts=1796298302', mode='cbc', iv=b'1' * 16)
    if iv_a == iv_b:
        problems.append('CBC 下 iv 未生效')

    if verbose:
        print('[S盒差异下标] %s' % [hex(i) for i in diff])
        print('[FK] %s' % [hex(x) for x in FK_MAGIC])
        print('[CK首/末] %08X / %08X' % (CK_MAGIC[0], CK_MAGIC[31]))
        print('[标准向量] %s' % std_ct)
        print('[rk首/末] %08X / %08X' % (rk[0], rk[31]))
        print('[样本密文] %s' % ct)
        if problems:
            print('[自检未通过] 共 %d 处:' % len(problems))
            for p in problems:
                print('  -', p)
        else:
            print('CHECKS_PASSED 全部自检通过')
    return not problems


if __name__ == '__main__':
    import sys
    print('key:', DEFAULT_KEY, 'len =', len(DEFAULT_KEY))
    if '--selftest' in sys.argv:
        ok = selftest()
        sys.exit(0 if ok else 1)
    selftest()
    print()
    print('ECB 密文 :', encrypt_hex('page=1&ts=1796298302'))
    print('CBC 密文 :', encrypt_hex('page=1&ts=1796298302', mode='cbc'))
    print('解密回读 :', decrypt_hex(encrypt_hex('page=1&ts=1796298302')).decode('utf-8'))