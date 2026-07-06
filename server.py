#!/usr/bin/env python3
"""Math MCP over streamable HTTP — FastAPI + uvicorn.

A comprehensive math utility server for reverse engineering with IDA Pro.
Provides number base conversion, bitwise operations, shifts, IEEE-754 analysis,
struct packing, ASCII lookups, and advanced RE tools (XOR, GUID, timestamps, etc.).
"""

import math
import struct
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI
from mcp import types
from mcp.server import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager

# ---------------------------------------------------------------------------
# MCP server
# ---------------------------------------------------------------------------

mcp = Server("math-mcp")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def parse_int(s: str) -> int:
    """Parse integer from string with multiple base support.
    
    Supports: decimal, hex (0x/0X or bare hex), binary (0b/0B), octal (0o/0O).
    Bare hex must contain at least one a-f/A-F to be recognized.
    """
    s = s.strip().replace("_", "")
    if s.startswith(("0x", "0X")): return int(s, 16)
    if s.startswith(("0b", "0B")): return int(s, 2)
    if s.startswith(("0o", "0O")): return int(s, 8)
    try:
        return int(s, 10)
    except ValueError:
        if all(c in "0123456789abcdefABCDEF" for c in s) and any(c in "abcdefABCDEF" for c in s):
            return int(s, 16)
        raise ValueError(f"Cannot parse '{s}' as integer")


def parse_num(s: str):
    """Return (value, is_int)."""
    try:    return parse_int(s), True
    except: return float(s), False


def fmt_all(n: int, width: int = 0) -> str:
    if n < 0:
        lines = [f"dec (signed): {n}"]
        if width:
            u = n & ((1 << width) - 1)
            nibbles = width // 4
            lines += [f"hex: 0x{u:0{nibbles}X}", f"bin: 0b{u:0{width}b}", f"oct: 0o{u:o}"]
        return "\n".join(lines)
    nibbles = max(1, (n.bit_length() + 3) // 4)
    bits    = max(1, n.bit_length())
    if width:
        nibbles = max(nibbles, width // 4)
        bits    = max(bits, width)
    return f"dec: {n}\nhex: 0x{n:0{nibbles}X}\nbin: 0b{n:0{bits}b}\noct: 0o{n:o}"


# ---------------------------------------------------------------------------
# Tool list
# ---------------------------------------------------------------------------

@mcp.list_tools()
async def list_tools() -> list[types.Tool]:
    return [
        types.Tool(
            name="calc",
            description="Basic arithmetic: add, sub, mul, div, mod, pow, sqrt, log, abs, neg, gcd, lcm.",
            inputSchema={
                "type": "object",
                "properties": {
                    "op":   {"type": "string", "enum": ["add","sub","mul","div","mod","pow","sqrt","log","abs","neg","gcd","lcm"]},
                    "a":    {"type": "string"},
                    "b":    {"type": "string"},
                    "base": {"type": "number", "default": 2},
                },
                "required": ["op", "a"],
            },
        ),
        types.Tool(
            name="convert",
            description="Convert a number between bases (dec/hex/bin/oct).",
            inputSchema={
                "type": "object",
                "properties": {
                    "value": {"type": "string"},
                    "to":    {"type": "string", "enum": ["dec","hex","bin","oct","all"], "default": "all"},
                },
                "required": ["value"],
            },
        ),
        types.Tool(
            name="bitwise",
            description="Bitwise AND / OR / XOR / NOT / NAND / NOR.",
            inputSchema={
                "type": "object",
                "properties": {
                    "op":    {"type": "string", "enum": ["and","or","xor","not","nand","nor"]},
                    "a":     {"type": "string"},
                    "b":     {"type": "string"},
                    "width": {"type": "integer", "default": 32},
                },
                "required": ["op", "a"],
            },
        ),
        types.Tool(
            name="shift",
            description="Bit shift / rotate: shl, shr, sar, rol, ror.",
            inputSchema={
                "type": "object",
                "properties": {
                    "op":     {"type": "string", "enum": ["shl","shr","sar","rol","ror"]},
                    "value":  {"type": "string"},
                    "amount": {"type": "integer"},
                    "width":  {"type": "integer", "default": 32},
                },
                "required": ["op", "value", "amount"],
            },
        ),
        types.Tool(
            name="endian",
            description="Swap byte order (little ↔ big endian) for 16/32/64-bit values.",
            inputSchema={
                "type": "object",
                "properties": {
                    "value": {"type": "string"},
                    "width": {"type": "integer", "enum": [16,32,64], "default": 32},
                },
                "required": ["value"],
            },
        ),
        types.Tool(
            name="sign_extend",
            description="Sign-extend a value from from_bits to to_bits.",
            inputSchema={
                "type": "object",
                "properties": {
                    "value":     {"type": "string"},
                    "from_bits": {"type": "integer"},
                    "to_bits":   {"type": "integer", "default": 64},
                },
                "required": ["value", "from_bits"],
            },
        ),
        types.Tool(
            name="pack",
            description="Pack an integer into raw bytes, or unpack hex bytes (struct format: <I, >H, <q).",
            inputSchema={
                "type": "object",
                "properties": {
                    "op":    {"type": "string", "enum": ["pack","unpack"]},
                    "fmt":   {"type": "string"},
                    "value": {"type": "string"},
                },
                "required": ["op", "fmt", "value"],
            },
        ),
        types.Tool(
            name="bitmask",
            description="Create a mask, or extract/set/clear/test a bit field.",
            inputSchema={
                "type": "object",
                "properties": {
                    "op":        {"type": "string", "enum": ["mask","extract","set","clear","test"]},
                    "high_bit":  {"type": "integer"},
                    "low_bit":   {"type": "integer", "default": 0},
                    "value":     {"type": "string"},
                    "set_value": {"type": "string"},
                },
                "required": ["op", "high_bit"],
            },
        ),
        types.Tool(
            name="float_bits",
            description="Inspect IEEE-754 float32/float64 bit layout.",
            inputSchema={
                "type": "object",
                "properties": {
                    "value": {"type": "string"},
                    "width": {"type": "integer", "enum": [32,64], "default": 32},
                },
                "required": ["value"],
            },
        ),
        types.Tool(
            name="ascii",
            description="Character ↔ code point lookup.",
            inputSchema={
                "type": "object",
                "properties": {
                    "value": {"type": "string"},
                },
                "required": ["value"],
            },
        ),
        types.Tool(
            name="string",
            description="Convert hex bytes or comma-separated decimals to ASCII string.",
            inputSchema={
                "type": "object",
                "properties": {
                    "value": {"type": "string"},
                },
                "required": ["value"],
            },
        ),
        types.Tool(
            name="crc32",
            description="Calculate CRC32 checksum of a string or hex bytes.",
            inputSchema={
                "type": "object",
                "properties": {
                    "value": {"type": "string"},
                },
                "required": ["value"],
            },
        ),
        types.Tool(
            name="base64",
            description="Encode to or decode from base64.",
            inputSchema={
                "type": "object",
                "properties": {
                    "op":    {"type": "string", "enum": ["encode", "decode"], "default": "encode"},
                    "value": {"type": "string"},
                },
                "required": ["value"],
            },
        ),
        types.Tool(
            name="hash",
            description="Calculate hash (md5/sha1/sha256/sha512) of a string or hex bytes.",
            inputSchema={
                "type": "object",
                "properties": {
                    "algo":  {"type": "string", "enum": ["md5", "sha1", "sha256", "sha512"], "default": "md5"},
                    "value": {"type": "string"},
                },
                "required": ["value"],
            },
        ),
        types.Tool(
            name="compare",
            description="Compare two numbers showing difference, ratio, and relationship.",
            inputSchema={
                "type": "object",
                "properties": {
                    "a": {"type": "string"},
                    "b": {"type": "string"},
                },
                "required": ["a", "b"],
            },
        ),
        types.Tool(
            name="align",
            description="Align a value up or down to a boundary (power of 2).",
            inputSchema={
                "type": "object",
                "properties": {
                    "value":     {"type": "string"},
                    "boundary":  {"type": "string"},
                    "direction": {"type": "string", "enum": ["up", "down"], "default": "up"},
                },
                "required": ["value", "boundary"],
            },
        ),
        types.Tool(
            name="xor",
            description="XOR cipher. XOR data with key (repeating key if shorter).",
            inputSchema={
                "type": "object",
                "properties": {
                    "value": {"type": "string", "description": "Data to XOR (hex or string)"},
                    "key":   {"type": "string", "description": "XOR key (hex or string)"},
                },
                "required": ["value", "key"],
            },
        ),
        types.Tool(
            name="guid",
            description="Parse or format GUID/UUID (16 bytes).",
            inputSchema={
                "type": "object",
                "properties": {
                    "value": {"type": "string", "description": "GUID bytes (hex) or GUID string"},
                },
                "required": ["value"],
            },
        ),
        types.Tool(
            name="timestamp",
            description="Convert timestamps (filetime, unix, dos).",
            inputSchema={
                "type": "object",
                "properties": {
                    "value": {"type": "string"},
                    "type":  {"type": "string", "enum": ["filetime", "unix", "dos"], "default": "unix"},
                },
                "required": ["value"],
            },
        ),
        types.Tool(
            name="popcount",
            description="Count the number of set bits (population count).",
            inputSchema={
                "type": "object",
                "properties": {
                    "value": {"type": "string"},
                    "width": {"type": "integer", "default": 32},
                },
                "required": ["value"],
            },
        ),
        types.Tool(
            name="bit_reverse",
            description="Reverse the bit order of a value.",
            inputSchema={
                "type": "object",
                "properties": {
                    "value": {"type": "string"},
                    "width": {"type": "integer", "default": 32},
                },
                "required": ["value"],
            },
        ),
        types.Tool(
            name="next_pow2",
            description="Find the next power of 2 greater than or equal to a value.",
            inputSchema={
                "type": "object",
                "properties": {
                    "value": {"type": "string"},
                },
                "required": ["value"],
            },
        ),
        types.Tool(
            name="hexdump",
            description="Format hex bytes as a traditional hex dump with ASCII.",
            inputSchema={
                "type": "object",
                "properties": {
                    "value": {"type": "string"},
                    "base":  {"type": "string", "default": "0"},
                },
                "required": ["value"],
            },
        ),
    ]


# ---------------------------------------------------------------------------
# Tool dispatch
# ---------------------------------------------------------------------------

@mcp.call_tool()
async def call_tool(name: str, arguments: dict) -> list[types.TextContent]:
    try:
        result = _dispatch(name, arguments)
    except Exception as exc:
        result = f"Error: {exc}"
    return [types.TextContent(type="text", text=result)]


def _dispatch(name: str, args: dict) -> str:

    if name == "calc":
        op = args["op"]
        a, is_int = parse_num(args["a"])

        if op in ("sqrt", "log", "abs", "neg"):
            if op == "sqrt":
                r = math.isqrt(int(a)) if is_int and a >= 0 else math.sqrt(a)
            elif op == "log":
                base = args.get("base", 2)
                r, is_int = math.log(a, base), False
            elif op == "abs":
                r = abs(a)
            elif op == "neg":
                r = -a
        else:
            b, b_int = parse_num(args["b"])
            is_int = is_int and b_int
            if   op == "add": r = a + b
            elif op == "sub": r = a - b
            elif op == "mul": r = a * b
            elif op == "div":
                if b == 0: return "Error: division by zero"
                r = a // b if is_int and a % b == 0 else a / b
                is_int = isinstance(r, int)
            elif op == "mod":
                if b == 0: return "Error: modulo by zero"
                r = a % b
            elif op == "pow":
                r = a ** b; is_int = isinstance(r, int)
            elif op == "gcd": r = math.gcd(int(a), int(b))
            elif op == "lcm": r = math.lcm(int(a), int(b))

        if is_int or (isinstance(r, float) and r == int(r)):
            return fmt_all(int(r))
        return str(r)

    elif name == "convert":
        n  = parse_int(args["value"])
        to = args.get("to", "all")
        if to == "all":  return fmt_all(n)
        if to == "dec":  return str(n)
        if to == "hex":  return f"0x{n:X}"
        if to == "bin":  return f"0b{n:b}"
        if to == "oct":  return f"0o{n:o}"

    elif name == "bitwise":
        op    = args["op"]
        a     = parse_int(args["a"])
        width = int(args.get("width", 32))
        mask  = (1 << width) - 1
        if op == "not":
            r = (~a) & mask
        else:
            b = parse_int(args["b"])
            if   op == "and":  r = a & b
            elif op == "or":   r = a | b
            elif op == "xor":  r = a ^ b
            elif op == "nand": r = (~(a & b)) & mask
            elif op == "nor":  r = (~(a | b)) & mask
        return fmt_all(r, width)

    elif name == "shift":
        op    = args["op"]
        v     = parse_int(args["value"])
        amt   = int(args["amount"])
        width = int(args.get("width", 32))
        mask  = (1 << width) - 1
        v    &= mask
        if op == "shl":
            r = (v << amt) & mask
        elif op == "shr":
            r = (v >> amt) & mask
        elif op == "sar":
            sign = (v >> (width - 1)) & 1
            r = v >> amt
            if sign and amt > 0:
                r |= ((1 << amt) - 1) << (width - amt)
            r &= mask
        elif op == "rol":
            amt %= width
            r = ((v << amt) | (v >> (width - amt))) & mask
        elif op == "ror":
            amt %= width
            r = ((v >> amt) | (v << (width - amt))) & mask
        return fmt_all(r, width)

    elif name == "endian":
        v      = parse_int(args["value"])
        width  = int(args.get("width", 32))
        nbytes = width // 8
        r = int.from_bytes(v.to_bytes(nbytes, "little"), "big")
        return fmt_all(r, width)

    elif name == "sign_extend":
        v         = parse_int(args["value"]) & ((1 << int(args["from_bits"])) - 1)
        from_bits = int(args["from_bits"])
        to_bits   = int(args.get("to_bits", 64))
        if (v >> (from_bits - 1)) & 1:
            r      = (v | (((1 << to_bits) - (1 << from_bits)))) & ((1 << to_bits) - 1)
            signed = r - (1 << to_bits)
            return f"sign bit set — negative\nunsigned extended: {fmt_all(r, to_bits)}\nsigned decimal:    {signed}"
        return f"sign bit clear — zero-extended:\n{fmt_all(v, to_bits)}"

    elif name == "pack":
        op  = args["op"]
        fmt = args["fmt"]
        if op == "pack":
            try:
                packed = struct.pack(fmt, parse_int(args["value"]))
                return f"bytes ({len(packed)}): {' '.join(f'{b:02X}' for b in packed)}\nhex: {''.join(f'{b:02X}' for b in packed)}"
            except struct.error as e:
                return f"Error: {e}"
        else:
            try:
                raw = bytes.fromhex(args["value"].replace(" ", "").replace("0x", ""))
            except ValueError as e:
                return f"Error: invalid hex - {e}"
            try:
                unpacked = struct.unpack(fmt, raw)
                return "\n".join(fmt_all(v) for v in unpacked)
            except struct.error as e:
                return f"Error: {e}"

    elif name == "bitmask":
        op   = args["op"]
        high = int(args["high_bit"])
        low  = int(args.get("low_bit", 0))
        
        if high < low:
            return f"Error: high_bit ({high}) must be >= low_bit ({low})"
        
        field_mask = ((1 << (high - low + 1)) - 1) << low
        pad_width  = max(8, high + 1)
        if op == "mask":
            return f"mask[{high}:{low}]:\n{fmt_all(field_mask, pad_width)}"
        v = parse_int(args.get("value", "0"))
        if op == "extract":
            return f"bits[{high}:{low}] extracted:\n{fmt_all((v & field_mask) >> low)}"
        elif op == "set":
            sv = parse_int(args.get("set_value", "0"))
            return f"after set bits[{high}:{low}]:\n{fmt_all((v & ~field_mask) | ((sv << low) & field_mask), pad_width)}"
        elif op == "clear":
            return f"after clear bits[{high}:{low}]:\n{fmt_all(v & ~field_mask, pad_width)}"
        elif op == "test":
            r = (v & field_mask) >> low
            return f"bits[{high}:{low}] = {r}  (0x{r:X}, 0b{r:b})"

    elif name == "float_bits":
        s     = args["value"].strip()
        width = int(args.get("width", 32))
        if s.startswith(("0x", "0X")):
            n = int(s, 16)
            if width == 32:
                return f"float:  {struct.unpack('>f', struct.pack('>I', n))[0]}\nhex: 0x{n:08X}\nbin: 0b{n:032b}"
            else:
                return f"double: {struct.unpack('>d', struct.pack('>Q', n))[0]}\nhex: 0x{n:016X}\nbin: 0b{n:064b}"
        f = float(s)
        if width == 32:
            n    = struct.unpack(">I", struct.pack(">f", f))[0]
            sign = (n >> 31) & 1; exp = (n >> 23) & 0xFF; mant = n & 0x7FFFFF
            return f"float32: {f}\nhex:  0x{n:08X}\nbin:  0b{n:032b}\nsign={sign}  exp={exp} (unbiased {exp-127})  mantissa=0x{mant:06X}"
        else:
            n    = struct.unpack(">Q", struct.pack(">d", f))[0]
            sign = (n >> 63) & 1; exp = (n >> 52) & 0x7FF; mant = n & 0x000FFFFFFFFFFFFF
            return f"float64: {f}\nhex:  0x{n:016X}\nbin:  0b{n:064b}\nsign={sign}  exp={exp} (unbiased {exp-1023})  mantissa=0x{mant:013X}"

    elif name == "ascii":
        s = args["value"].strip()
        # Single character input (not starting with 0x/0b/0o) → return its code point
        if len(s) == 1 and not s.startswith(("0x", "0X", "0b", "0B", "0o", "0O")):
            cp = ord(s)
            return f"'{s}' → dec={cp}, hex=0x{cp:02X}, bin=0b{cp:08b}, oct=0o{cp:o}, chr='{chr(cp)}'"
        # Numeric input (decimal, hex, etc.) → return the character
        try:
            cp = parse_int(s)
            if cp > 0x10FFFF:
                return f"Error: code point {cp} exceeds Unicode maximum (0x10FFFF)"
            char = chr(cp)
            printable = char if char.isprintable() else f"\\u{cp:04X}"
            return f"code point {cp} (0x{cp:X}) → '{printable}'"
        except ValueError:
            # If parsing fails and it's multiple characters, return error
            if len(s) > 1:
                return f"Error: '{s}' is not a valid code point. For multiple characters, use numeric values."
            return f"Error: Cannot parse '{s}' as code point"

    elif name == "string":
        s = args["value"].strip()
        if not s:
            return "Error: value cannot be empty"
        try:
            raw = bytes.fromhex(s.replace(" ", "").replace("0x", ""))
            result = raw.decode("ascii", errors="replace")
            printable = "".join(c if c.isprintable() else f"\\x{raw[i]:02x}" for i, c in enumerate(result))
            return f"hex: {s}\nascii: {printable}\nlength: {len(raw)} bytes"
        except Exception:
            pass
        try:
            vals = [int(x.strip()) for x in s.split(",")]
            if any(v < 0 or v > 255 for v in vals):
                return "Error: decimal values must be 0-255"
            raw = bytes(vals)
            result = raw.decode("ascii", errors="replace")
            printable = "".join(c if c.isprintable() else f"\\x{raw[i]:02x}" for i, c in enumerate(result))
            return f"dec: {vals}\nascii: {printable}\nlength: {len(raw)} bytes"
        except ValueError as e:
            return f"Error: invalid input - {e}"

    elif name == "crc32":
        import zlib
        s = args["value"]
        try:
            raw = bytes.fromhex(s.replace(" ", "").replace("0x", ""))
        except Exception:
            raw = s.encode("utf-8")
        crc = zlib.crc32(raw) & 0xFFFFFFFF
        return f"input: {s}\ncrc32: 0x{crc:08X}\ncrc32 (signed): {crc if crc < 0x80000000 else crc - 0x100000000}"

    elif name == "base64":
        import base64
        op = args.get("op", "encode")
        s = args["value"]
        if not s:
            return "Error: value cannot be empty"
        try:
            if op == "encode":
                try:
                    raw = bytes.fromhex(s.replace(" ", "").replace("0x", ""))
                except Exception:
                    raw = s.encode("utf-8")
                encoded = base64.b64encode(raw).decode("ascii")
                return f"input: {s}\nbase64: {encoded}"
            else:
                raw = base64.b64decode(s)
                try:
                    decoded = raw.decode("utf-8")
                    return f"base64: {s}\nutf-8: {decoded}\nhex: {raw.hex().upper()}"
                except Exception:
                    return f"base64: {s}\nhex: {raw.hex().upper()}\nbytes: {len(raw)}"
        except Exception as e:
            return f"Error: {e}"

    elif name == "hash":
        import hashlib
        algo = args.get("algo", "md5").lower()
        s = args["value"]
        try:
            raw = bytes.fromhex(s.replace(" ", "").replace("0x", ""))
        except Exception:
            raw = s.encode("utf-8")
        
        if algo == "md5":
            h = hashlib.md5(raw).hexdigest()
        elif algo == "sha1":
            h = hashlib.sha1(raw).hexdigest()
        elif algo == "sha256":
            h = hashlib.sha256(raw).hexdigest()
        elif algo == "sha512":
            h = hashlib.sha512(raw).hexdigest()
        else:
            return f"Error: unknown algorithm '{algo}'. Supported: md5, sha1, sha256, sha512"
        return f"algo: {algo}\ninput: {s}\nhash: {h}"

    elif name == "compare":
        a = parse_int(args["a"])
        b = parse_int(args["b"])
        diff = a - b
        lines = [
            f"a = {a} (0x{a:X}, 0b{a:b})",
            f"b = {b} (0x{b:X}, 0b{b:b})",
            f"a - b = {diff} (0x{diff & 0xFFFFFFFF:X} signed: {diff})",
            f"b - a = {-diff} (0x{(-diff) & 0xFFFFFFFF:X} signed: {-diff})",
        ]
        if a > b:
            lines.append(f"a > b by {diff}")
        elif b > a:
            lines.append(f"b > a by {-diff}")
        else:
            lines.append("a == b")
        if a != 0 and b != 0:
            ratio = a / b
            lines.append(f"a / b = {ratio:.6f}")
        return "\n".join(lines)

    elif name == "align":
        value = parse_int(args["value"])
        boundary = parse_int(args["boundary"])
        direction = args.get("direction", "up")
        
        if boundary <= 0:
            return "Error: boundary must be positive"
        # Check if boundary is a power of 2
        if boundary & (boundary - 1) != 0:
            return f"Error: boundary {boundary} is not a power of 2"
        
        if direction == "up":
            aligned = (value + boundary - 1) & ~(boundary - 1)
        else:
            aligned = value & ~(boundary - 1)
        
        diff = aligned - value
        return f"value: {value} (0x{value:X})\nboundary: {boundary} (0x{boundary:X})\ndirection: {direction}\naligned: {aligned} (0x{aligned:X})\ndifference: {diff:+d}"

    elif name == "xor":
        s = args["value"]
        key = args["key"]
        try:
            data = bytes.fromhex(s.replace(" ", "").replace("0x", ""))
        except Exception:
            data = s.encode("utf-8")
        
        try:
            key_bytes = bytes.fromhex(key.replace(" ", "").replace("0x", ""))
        except Exception:
            key_bytes = key.encode("utf-8")
        
        if not key_bytes:
            return "Error: key cannot be empty"
        
        result = bytes([data[i] ^ key_bytes[i % len(key_bytes)] for i in range(len(data))])
        
        try:
            ascii_result = result.decode("ascii")
            printable = "".join(c if c.isprintable() else f"\\x{result[i]:02x}" for i, c in enumerate(ascii_result))
        except Exception:
            printable = None
        
        lines = [f"input: {s}", f"key: {key}", f"xor result (hex): {result.hex().upper()}"]
        if printable:
            lines.append(f"xor result (ascii): {printable}")
        lines.append(f"length: {len(result)} bytes")
        return "\n".join(lines)

    elif name == "guid":
        s = args["value"].strip()
        
        if "-" in s:
            parts = s.replace("-", "").upper()
            try:
                raw = bytes.fromhex(parts)
            except Exception:
                return f"Error: invalid GUID format '{s}'"
        else:
            try:
                raw = bytes.fromhex(s.replace(" ", "").replace("0x", ""))
            except Exception:
                return f"Error: cannot parse '{s}' as GUID bytes"
        
        if len(raw) != 16:
            return f"Error: GUID must be 16 bytes, got {len(raw)}"
        
        data1 = int.from_bytes(raw[0:4], "little")
        data2 = int.from_bytes(raw[4:6], "little")
        data3 = int.from_bytes(raw[6:8], "little")
        data4 = raw[8:16]
        
        guid_str = f"{data1:08X}-{data2:04X}-{data3:04X}-{data4[0]:02X}{data4[1]:02X}-{data4[2]:02X}{data4[3]:02X}{data4[4]:02X}{data4[5]:02X}{data4[6]:02X}{data4[7]:02X}"
        uuid_str = f"{raw[0:4].hex()}-{raw[4:6].hex()}-{raw[6:8].hex()}-{raw[8:10].hex()}-{raw[10:16].hex()}"
        
        return f"input: {s}\nGUID (mixed-endian): {guid_str}\nUUID (RFC 4122):     {uuid_str.upper()}\nraw bytes: {' '.join(f'{b:02X}' for b in raw)}"

    elif name == "timestamp":
        from datetime import datetime, timezone
        
        value = parse_int(args["value"])
        ts_type = args.get("type", "unix").lower()
        
        try:
            if ts_type == "filetime" or ts_type == "ntfs":
                unix_ts = (value - 116444736000000000) / 10000000
                dt = datetime.fromtimestamp(unix_ts, tz=timezone.utc)
                return f"type: FILETIME\ninput: {value}\nunix timestamp: {int(unix_ts)}\nUTC: {dt.strftime('%Y-%m-%d %H:%M:%S')}\nlocal: {dt.astimezone().strftime('%Y-%m-%d %H:%M:%S %Z')}"
            elif ts_type == "unix":
                dt = datetime.fromtimestamp(value, tz=timezone.utc)
                return f"type: Unix timestamp\ninput: {value}\nUTC: {dt.strftime('%Y-%m-%d %H:%M:%S')}\nlocal: {dt.astimezone().strftime('%Y-%m-%d %H:%M:%S %Z')}"
            elif ts_type == "dos":
                date_part = (value >> 16) & 0xFFFF
                time_part = value & 0xFFFF
                year = 1980 + ((date_part >> 9) & 0x7F)
                month = (date_part >> 5) & 0x0F
                day = date_part & 0x1F
                hour = (time_part >> 11) & 0x1F
                minute = (time_part >> 5) & 0x3F
                second = (time_part & 0x1F) * 2
                return f"type: DOS timestamp\ninput: 0x{value:08X}\ndate: {year:04d}-{month:02d}-{day:02d}\ntime: {hour:02d}:{minute:02d}:{second:02d}"
            else:
                return f"Error: unknown timestamp type '{ts_type}'. Supported: filetime, unix, dos"
        except Exception as e:
            return f"Error: {e}"

    elif name == "popcount":
        value = parse_int(args["value"])
        width = int(args.get("width", 32))
        mask = (1 << width) - 1
        value &= mask
        
        count = bin(value).count("1")
        density = (count / width) * 100
        
        return f"value: 0x{value:X} ({width}-bit)\nbinary: 0b{value:0{width}b}\nset bits: {count}\nclear bits: {width - count}\ndensity: {density:.1f}%"

    elif name == "bit_reverse":
        value = parse_int(args["value"])
        width = int(args.get("width", 32))
        mask = (1 << width) - 1
        value &= mask
        
        reversed_val = 0
        for i in range(width):
            if value & (1 << i):
                reversed_val |= 1 << (width - 1 - i)
        
        return f"input: 0x{value:X}\ninput binary:  0b{value:0{width}b}\nreversed: 0x{reversed_val:X}\nreversed binary: 0b{reversed_val:0{width}b}"

    elif name == "next_pow2":
        value = parse_int(args["value"])
        
        if value <= 0:
            return "Error: value must be positive"
        
        if value & (value - 1) == 0:
            result = value
            is_exact = True
        else:
            result = 1 << (value.bit_length())
            is_exact = False
        
        prev_pow2 = result >> 1 if result > 1 else 0
        
        note = "Note: input is already a power of 2" if is_exact else ""
        return f"input: {value} (0x{value:X})\nnext power of 2: {result} (0x{result:X}, 2^{result.bit_length() - 1})\nprevious power of 2: {prev_pow2} (0x{prev_pow2:X})\n{note}".strip()

    elif name == "hexdump":
        s = args["value"]
        base_addr = parse_int(args.get("base", "0"))
        
        if not s:
            return "Error: value cannot be empty"
        
        try:
            data = bytes.fromhex(s.replace(" ", "").replace("0x", ""))
        except Exception:
            data = s.encode("utf-8")
        
        if not data:
            return "Error: no data to display"
        
        lines = []
        for i in range(0, len(data), 16):
            chunk = data[i:i+16]
            addr = base_addr + i
            
            line = f"{addr:08X}  "
            hex_part1 = " ".join(f"{b:02X}" for b in chunk[:8])
            hex_part2 = " ".join(f"{b:02X}" for b in chunk[8:16])
            line += f"{hex_part1:<24} {hex_part2:<24} "
            ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            line += f"|{ascii_part}|"
            lines.append(line)
        
        return f"input: {len(data)} bytes\n\n" + "\n".join(lines)

    return f"Unknown tool: {name}"


# ---------------------------------------------------------------------------
# FastAPI app with streamable HTTP transport
# ---------------------------------------------------------------------------

session_manager = StreamableHTTPSessionManager(
    app=mcp,
    event_store=None,
    stateless=True,
)


@asynccontextmanager
async def lifespan(_: FastAPI):
    async with session_manager.run():
        yield


async def _mcp_asgi(scope, receive, send):
    await session_manager.handle_request(scope, receive, send)


app = FastAPI(title="Math MCP", lifespan=lifespan)
app.mount("/mcp", app=_mcp_asgi)


if __name__ == "__main__":
    uvicorn.run("server:app", host="0.0.0.0", port=3000, log_level="info")
