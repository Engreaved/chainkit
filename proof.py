#!/usr/bin/env python3
# @name: eth-proof
# @description: Trustless EVM reads with zero dependencies - account state AND storage slots. Implements Keccak-256 (stdlib has sha3_256, which is NIST SHA3 with different padding and will NOT produce Ethereum hashes) and Merkle-Patricia account-proof verification against a state root, so a balance or a token mapping value can be proven rather than trusted. Storage tries are keyed by keccak256(slot_key), not the slot key - walking the raw key misses every node. Gotcha: a proof only means something against a state root you trust; verify the root across independent providers, and never accept a value the proof does not reproduce.
# @tags: ethereum, proof, merkle-patricia, keccak, trustless, stdlib

import hashlib

# ---------------------------------------------------------------- Keccak-256
# hashlib.sha3_256 is NOT Keccak-256: SHA3 uses 0x06 padding, Ethereum uses 0x01.
_MASK = (1 << 64) - 1
_RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
       0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
       0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
       0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
       0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
       0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
        [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]


def _rol(x, n):
    n %= 64
    return ((x << n) | (x >> (64 - n))) & _MASK if n else x


def _keccak_f(a):
    for rnd in range(24):
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(a[x + 5 * y], _ROT[x][y])
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & _MASK) & b[(x + 2) % 5 + 5 * y]
        a[0] ^= _RC[rnd]
    return a


def keccak256(data: bytes) -> bytes:
    rate = 136
    a = [0] * 25
    msg = bytearray(data)
    msg.append(0x01)                       # Keccak padding, not SHA3's 0x06
    while len(msg) % rate:
        msg.append(0x00)
    msg[-1] ^= 0x80
    for off in range(0, len(msg), rate):
        block = msg[off:off + rate]
        for i in range(rate // 8):
            a[i] ^= int.from_bytes(block[i * 8:(i + 1) * 8], "little")
        a = _keccak_f(a)
    out = b"".join(l.to_bytes(8, "little") for l in a[:4])
    return out[:32]


# ---------------------------------------------------------------- RLP
def rlp_decode(data: bytes):
    item, rest = _rlp_item(data, 0)
    if rest != len(data):
        raise ValueError(f"trailing bytes: {len(data) - rest}")
    return item


def _rlp_item(b, i):
    if i >= len(b):
        raise ValueError("truncated")
    p = b[i]
    if p < 0x80:
        return bytes([p]), i + 1
    if p <= 0xB7:
        ln = p - 0x80
        return b[i + 1:i + 1 + ln], i + 1 + ln
    if p <= 0xBF:
        ll = p - 0xB7
        ln = int.from_bytes(b[i + 1:i + 1 + ll], "big")
        s = i + 1 + ll
        return b[s:s + ln], s + ln
    if p <= 0xF7:
        ln = p - 0xC0
        s = i + 1
        return _rlp_list(b, s, s + ln), s + ln
    ll = p - 0xF7
    ln = int.from_bytes(b[i + 1:i + 1 + ll], "big")
    s = i + 1 + ll
    return _rlp_list(b, s, s + ln), s + ln


def _rlp_list(b, s, e):
    out = []
    i = s
    while i < e:
        it, i = _rlp_item(b, i)
        out.append(it)
    return out


# ---------------------------------------------------------------- MPT proof
def _nibbles(key: bytes):
    out = []
    for byte in key:
        out.extend((byte >> 4, byte & 0x0F))
    return out


def _decompress_path(path: bytes):
    """Hex-prefix encoded path -> (nibble list, is_leaf)."""
    if not path:
        return [], False
    flag = path[0] >> 4
    nib = _nibbles(path)
    is_leaf = bool(flag & 2)
    if flag & 1:
        return nib[1:], is_leaf
    return nib[2:], is_leaf


def storage_slot_key(address: str, slot: int, inner: str = None) -> bytes:
    """Mapping slot key for `address` (the mapping key) at mapping slot index `slot`.
    Solidity: keccak256(pad32(key) || pad32(slot)).
    Nested mapping: keccak256(pad32(inner) || keccak256(pad32(outer) || pad32(slot)))."""
    pad = bytes.fromhex(address[2:].rjust(64, "0"))
    k = keccak256(pad + slot.to_bytes(32, "big"))
    if inner is None:
        return k
    inner_b = bytes.fromhex(inner[2:].rjust(64, "0"))
    return keccak256(inner_b + k)


def verify_storage_proof(slot_key: bytes, proof_nodes, storage_root) -> int:
    """Walk a storage proof. Returns the stored integer, or None if it does not reproduce
    storage_root. A storage leaf holds the RLP of the value with leading zeros stripped."""
    # A storage trie is keyed by keccak256(slot_key), exactly as the account trie is keyed
    # by keccak256(address). Walking the raw slot key misses every node.
    key = _nibbles(keccak256(slot_key))
    want = (storage_root.hex() if isinstance(storage_root, bytes) else str(storage_root)).lower()
    if want.startswith("0x"):
        want = want[2:]
    nodes = {}
    for raw in proof_nodes:
        h = raw[2:] if isinstance(raw, str) and raw.startswith("0x") else raw
        blob = bytes.fromhex(h) if isinstance(h, str) else h
        nodes[keccak256(blob).hex()] = rlp_decode(blob)
    cur, pos = want, 0
    if not nodes:
        return 0 if want == keccak256(b"").hex() else None
    for _ in range(64):
        node = nodes.get(cur)
        if node is None:
            return None
        if len(node) == 17:
            if pos >= len(key):
                return None
            cur = node[key[pos]].hex()
            pos += 1
            continue
        if len(node) != 2:
            return None
        path, is_leaf = _decompress_path(node[0])
        if key[pos:pos + len(path)] != path:
            return None
        pos += len(path)
        if is_leaf:
            v = rlp_decode(node[1])
            return int.from_bytes(v, "big") if v else 0
        cur = node[1].hex()
    return None


def verify_account_proof(address: str, proof_nodes, state_root: bytes):
    """Walk the Merkle-Patricia proof for keccak256(address) and return the account
    tuple if (and only if) it reproduces state_root. Returns None on any mismatch."""
    key = _nibbles(keccak256(bytes.fromhex(address[2:])))
    # node keys are bare hex (keccak().hex()); the RPC sends 0x-prefixed. Normalise both.
    want_root = (state_root.hex() if isinstance(state_root, bytes) else str(state_root)).lower()
    if want_root.startswith("0x"):
        want_root = want_root[2:]
    nodes = {}
    for raw in proof_nodes:
        raw = raw[2:] if isinstance(raw, str) and raw.startswith("0x") else raw
        blobby = bytes.fromhex(raw) if isinstance(raw, str) else raw
        nodes[keccak256(blobby).hex()] = rlp_decode(blobby)
    cur = want_root.lower()
    pos = 0
    for _ in range(64):
        node = nodes.get(cur)
        if node is None:
            return None
        if len(node) == 17:
            if pos >= len(key):
                return None
            cur = node[key[pos]].hex()
            pos += 1
            continue
        if len(node) != 2:
            return None
        path, is_leaf = _decompress_path(node[0])
        if key[pos:pos + len(path)] != path:
            return None
        pos += len(path)
        if is_leaf:
            acct = rlp_decode(node[1])
            return {"nonce": int.from_bytes(acct[0], "big") if acct[0] else 0,
                    "balance": int.from_bytes(acct[1], "big") if acct[1] else 0,
                    "storage_root": acct[2].hex(),
                    "code_hash": acct[3].hex()}
        cur = node[1].hex()
    return None
