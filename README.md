# Math MCP

[![Python](https://img.shields.io/badge/python-3.14+-blue.svg)](https://www.python.org/)
[![MCP](https://img.shields.io/badge/MCP-1.6.0+-purple.svg)](https://github.com/modelcontextprotocol/python-sdk)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-green.svg)](https://fastapi.tiangolo.com/)
[![License](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

A comprehensive math utility server implementing the **Model Context Protocol (MCP)** over streamable HTTP. Designed primarily for **reverse engineering** workflows in tools like IDA Pro, Ghidra, x64dbg, and others — but equally useful as a general-purpose math sidekick for any LLM-powered coding assistant.

---

## Features

- **Base conversion** — decimal, hex, binary, octal, all at once
- **Bitwise operations** — AND, OR, XOR, NOT, NAND, NOR
- **Bit shifts & rotates** — logical, arithmetic, rotate left/right
- **Endianness** — swap between little and big endian for 16/32/64-bit values
- **IEEE-754 floats** — inspect float32/float64 sign, exponent, mantissa, bit layout
- **Struct packing** — `struct.pack` / `struct.unpack` with arbitrary format strings
- **Bit fields** — create masks, extract, set, clear, test arbitrary bit ranges
- **ASCII / Unicode** — character to code point lookup, hex bytes to string
- **XOR cipher** — XOR data with a repeating key (hex or string input)
- **GUID / UUID** — parse mixed-endian GUID and RFC 4122 UUID from raw bytes
- **Timestamp conversion** — FILETIME (NTFS), Unix, DOS timestamps
- **Hashing** — MD5, SHA1, SHA256, SHA512
- **Hex dump** — traditional format with ASCII sidebar
- **And more** — CRC32, base64, sign extension, alignment, popcount, bit reverse, next power of 2

---

## Tools Reference

### Arithmetic

| Tool | Description | Example |
|------|-------------|---------|
| `calc` | Add, sub, mul, div, mod, pow, sqrt, log, abs, neg, gcd, lcm | `calc(op="add", a="0xFF", b="1")` |

### Number Conversion

| Tool | Description | Example |
|------|-------------|---------|
| `convert` | Convert between dec/hex/bin/oct | `convert(value="0xFF", to="dec")` |

### Bitwise & Shift

| Tool | Description | Example |
|------|-------------|---------|
| `bitwise` | AND, OR, XOR, NOT, NAND, NOR | `bitwise(op="xor", a="0xAB", b="0xCD")` |
| `shift` | SHL, SHR, SAR, ROL, ROR | `shift(op="rol", value="0x80000000", amount=1)` |
| `popcount` | Count set bits | `popcount(value="0xFF")` |
| `bit_reverse` | Reverse bit order | `bit_reverse(value="0x12345678")` |
| `bitmask` | Create / extract / set / clear / test bit fields | `bitmask(op="mask", high_bit=7)` |

### Data Layout

| Tool | Description | Example |
|------|-------------|---------|
| `endian` | Swap byte order (16/32/64-bit) | `endian(value="0x12345678", width=32)` |
| `sign_extend` | Sign-extend from N to M bits | `sign_extend(value="0x80", from_bits=8)` |
| `pack` | struct.pack / unpack | `pack(op="pack", fmt="<I", value="0xDEADBEEF")` |
| `align` | Align to power-of-2 boundary | `align(value="0x1235", boundary=16)` |

### Float Analysis

| Tool | Description | Example |
|------|-------------|---------|
| `float_bits` | Inspect IEEE-754 float layout | `float_bits(value="3.14159", width=32)` |

### String & Encoding

| Tool | Description | Example |
|------|-------------|---------|
| `ascii` | Character ↔ code point | `ascii(value="A")` or `ascii(value="0x41")` |
| `string` | Hex/dec bytes to ASCII string | `string(value="48 65 6C 6C 6F")` |
| `base64` | Encode or decode base64 | `base64(op="encode", value="Hello")` |
| `crc32` | CRC32 checksum | `crc32(value="Hello")` |
| `hash` | MD5 / SHA1 / SHA256 / SHA512 | `hash(algo="sha256", value="Hello")` |

### Reverse Engineering Utilities

| Tool | Description | Example |
|------|-------------|---------|
| `xor` | XOR cipher (repeating key) | `xor(value="1A2B", key="FF")` |
| `guid` | Parse GUID from raw bytes or string | `guid(value="3B3E9B7A5C3D4E2F8A1B6C7D8E9F0A1B")` |
| `timestamp` | Convert FILETIME / Unix / DOS | `timestamp(value="0x1D2E3F4A", type="dos")` |
| `compare` | Compare two numbers with diff/ratio | `compare(a="0x100", b="0x80")` |
| `hexdump` | Traditional hex dump with ASCII | `hexdump(value="48656C6C6F")` |
| `next_pow2` | Next power of 2 | `next_pow2(value="0x500")` |

---

## Getting Started

### Prerequisites

- **Docker** (recommended) — any modern Docker installation
- **or** Python >= 3.14 with `uv` installed

### Docker (recommended)

```bash
# Build the image
docker build -t math-mcp .

# Run in background, mapping host port 13338 to container port 3000
docker run -d -p 13338:3000 --name MathMCP --restart unless-stopped math-mcp

# Verify it's running
docker logs MathMCP

# Stop when done
docker stop MathMCP && docker rm MathMCP
```

### Docker Compose

Create a `docker-compose.yml`:

```yaml
services:
  math-mcp:
    build: .
    ports:
      - "13338:3000"
    container_name: MathMCP
    restart: unless-stopped
```

Then:

```bash
docker compose up -d
```

### Native (Python 3.14+)

```bash
# Install uv (if not already installed)
pip install uv

# Sync dependencies
uv sync

# Run the server
uv run python server.py
```

### Windows (Start.bat)

A convenience script is included:

```bat
Start.bat
```

This builds the Docker image and runs the container on port **13338**.

---

## Configuration

### MCP Client Integration

Add to your MCP client configuration (e.g., `~/.config/opencode/opencode.json`, `claude_desktop_config.json`, or Continue config):

```json
{
  "mcpServers": {
    "math-mcp": {
      "type": "url",
      "url": "http://localhost:13338/mcp"
    }
  }
}
```

### Environment / Arguments

The server listens on `0.0.0.0:3000` by default. To change the port, modify the `uvicorn.run()` call in `server.py` or the Docker port mapping.

---

## API

The MCP endpoint uses the **streamable HTTP transport** (SSE + JSON-RPC).

| Path | Method | Description |
|------|--------|-------------|
| `/mcp` | POST | MCP JSON-RPC endpoint over SSE |

Health check (FastAPI default):

```bash
curl http://localhost:13338/docs
```

---

## Project Structure

```
math-mcp/
├── server.py          # MCP server implementation with all tools
├── pyproject.toml     # Python project metadata & dependencies
├── Dockerfile         # Multi-stage Docker build (uv + python:3.14-alpine)
├── Start.bat          # Convenience script for Windows
└── README.md          # This file
```

---

## Building from Source

```bash
git clone https://github.com/yourusername/math-mcp.git
cd math-mcp

# Development with hot reload
uv run uvicorn server:app --host 0.0.0.0 --port 3000 --reload

# Production via Docker
docker build -t math-mcp .
docker run -d -p 13338:3000 --name MathMCP math-mcp
```

---

## Example: Tools in Action

### Convert hex to all bases

```
Input:  convert(value="0xDEAD")
Output: dec: 57005
        hex: 0xDEAD
        bin: 0b1101111010101101
        oct: 0o157255
```

### Inspect a float32

```
Input:  float_bits(value="3.14159", width=32)
Output: float32: 3.14159
        hex:  0x40490FD0
        bin:  0b01000000010010010000111111010000
        sign=0  exp=128 (unbiased 1)  mantissa=0x490FD0
```

### XOR cipher

```
Input:  xor(value="48656C6C6F", key="FF")
Output: xor result (hex): B79A939390
        xor result (ascii): \xb7\x9a\x93\x93\x90
```

---

## License

MIT — feel free to use, modify, and distribute.
