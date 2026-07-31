#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import sys
from textwrap import wrap
from unicodedata import east_asian_width


class Reader:
    def __init__(self, data): self.data, self.pos = data, 0
    def take(self, n):
        start, self.pos = self.pos, self.pos + n
        return start, self.data[start:self.pos]

rows = []

def add(start, raw, note):
    end = start + len(raw) - 1
    rows.append((str(start) if start == end else f"{start}-{end}", raw.hex(), note))

def field(r, n, note):
    start, raw = r.take(n)
    add(start, raw, note(raw))
    return raw

def compact_size(r, name):
    start, first = r.take(1)
    prefix = first[0]
    size = 0 if prefix < 0xfd else {0xfd: 2, 0xfe: 4, 0xff: 8}[prefix]
    _, tail = r.take(size)
    raw = first + tail
    value = prefix if size == 0 else int.from_bytes(tail, "little")
    add(start, raw, f"{name} = {value}")
    return value

def script_type(script):
    h = script.hex()
    if len(script) == 22 and script[:2] == b"\x00\x14":
        return f"P2WPKH，公钥哈希={h[4:]}"
    if len(script) == 34 and script[:2] == b"\x00\x20": return "P2WSH"
    if len(script) == 25 and script[:3] == b"\x76\xa9\x14": return "P2PKH"
    if len(script) == 23 and script[:2] == b"\xa9\x14": return "P2SH"
    if len(script) == 34 and script[:2] == b"\x51\x20": return "P2TR"
    if script[:1] == b"\x6a": return "OP_RETURN"
    return "其他脚本"

def witness_name(data, index):
    if data[:1] == b"\x30" or (index == 0 and len(data) in (64, 65)):
        return "签名"
    if len(data) in (33, 65) and data[:1] in (b"\x02", b"\x03", b"\x04"):
        return "公钥"
    return f"witness[{index}]"

def parse(tx_hex):
    raw = bytes.fromhex("".join(tx_hex.split()))
    r = Reader(raw)

    field(r, 4, lambda b: f"Version = {int.from_bytes(b, 'little', signed=True)}")

    segwit = r.data[r.pos:r.pos + 1] == b"\x00" and r.data[r.pos + 1:r.pos + 2] != b"\x00"
    if segwit:
        field(r, 1, lambda b: "SegWit marker")
        field(r, 1, lambda b: f"SegWit flag = 0x{b.hex()}")

    vin_count = compact_size(r, "vin 数量")
    for i in range(vin_count):
        field(r, 32, lambda b, i=i: f"vin[{i}] 前序 TXID = {b[::-1].hex()}")
        field(r, 4, lambda b, i=i: f"vin[{i}] vout = {int.from_bytes(b, 'little')}")
        n = compact_size(r, f"vin[{i}] scriptSig 长度")
        if n: field(r, n, lambda b, i=i: f"vin[{i}] scriptSig")
        field(r, 4, lambda b, i=i: f"vin[{i}] sequence = 0x{int.from_bytes(b, 'little'):08x}")

    vout_count = compact_size(r, "vout 数量")
    for i in range(vout_count):
        field(r, 8, lambda b, i=i: f"vout[{i}] 金额 = {int.from_bytes(b, 'little')} sat")
        n = compact_size(r, f"vout[{i}] scriptPubKey 长度")
        field(r, n, lambda b, i=i: f"vout[{i}] scriptPubKey：{script_type(b)}")

    if segwit:
        for i in range(vin_count):
            count = compact_size(r, f"vin[{i}] witness 元素数")
            for j in range(count):
                n = compact_size(r, f"vin[{i}] witness[{j}] 长度")
                start, data = r.take(n)
                name = witness_name(data, j)
                pos, hx, _ = rows[-1]
                rows[-1] = (pos, hx, f"vin[{i}] {name}长度 = {n}")
                add(start, data, f"vin[{i}] {name}")

    field(r, 4, lambda b: f"Locktime = {int.from_bytes(b, 'little')}")
    return raw

def display_width(text):
    return sum(2 if east_asian_width(c) in "WFA" else 1 for c in text)

def pad(text, width):
    return text + " " * (width - display_width(text))

def print_table():
    shown = []
    for pos, hx, note in rows:
        parts = wrap(hx, 64) or [""]
        for i, part in enumerate(parts):
            shown.append((pos if i == 0 else "", part, note if i == 0 else ""))

    data = [("字节序号", "原始十六进制数据", "功能")] + shown
    widths = [max(display_width(str(row[i])) for row in data) for i in range(3)]
    line = "+" + "+".join("-" * (w + 2) for w in widths) + "+"

    print(line)
    for i, row in enumerate(data):
        print("| " + " | ".join(pad(str(row[j]), widths[j]) for j in range(3)) + " |")
        if i == 0: print(line)
    print(line)

tx_hex = sys.argv[1] if len(sys.argv) > 1 else sys.stdin.read()
raw = parse(tx_hex)
print_table()
print(f"解析完成：{len(raw)} 字节。")
