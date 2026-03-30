#!/usr/bin/env python3
"""
PW Live / PenPencil ClearKey DRM Key Extractor
Reverse engineered from 2167.fdcf1d75.chunk.js

Full chain:
  MPD (local file OR URL) → KID hex
  y(token, KID) → C() → key param (UTF-16LE hex)
  GET /get-otp?key=<param> → OTP string
  p(token, OTP) → raw AES-128 key bytes → hex

Bearer token is obtained from:
  POST https://api.penpencil.co/uxncc-be-go/video-stats/v1/register-session
  (captured from browser/app network traffic — look for "token" in the response)
"""

import asyncio
import os
import re
import sys
import httpx

# ─────────────────────────────────────────────
# DEFAULTS  (loaded from config.json)
# ─────────────────────────────────────────────
import json as _json

def _load_config():
    """Load defaults from config.json if it exists."""
    cfg_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")
    if os.path.isfile(cfg_path):
        with open(cfg_path, "r", encoding="utf-8") as f:
            return _json.load(f)
    return {}

_CFG = _load_config()
DEFAULT_TOKEN    = _CFG.get("token", "")
DEFAULT_API      = _CFG.get("api", "https://api.penpencil.co")
# First video entry in config (for standalone pw_decrypt.py usage)
_first_video     = _CFG.get("videos", [{}])[0] if _CFG.get("videos") else {}
DEFAULT_MPD_PATH = _first_video.get("mpd_file", "master.mpd")
DEFAULT_MPD_URL  = _first_video.get("mpd_url", "")
# ─────────────────────────────────────────────

# Custom base64 charset — standard alphabet + '=' included at index 64
# '=' at 64 acts as padding sentinel in the decode loop (if r_ != 64)
_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="


# ── Primitive: cyclic key schedule ──────────────────────────────────────────

def _f(token: str, i: int) -> int:
    """JS: f = (e, t) => e.charCodeAt(Math.floor(t % e.length))"""
    return ord(token[int(i % len(token))])


# ── Custom base64 encode (JS: m) ─────────────────────────────────────────────

def _b64_encode(data: list) -> str:
    """
    JS m() — encode byte array with the custom _B64 charset.
    Identical to standard base64 encode except uses _B64 table directly.
    """
    u, v = 0, ""
    length = len(data)
    while u < length:
        t = data[u] if u < length else 0; u += 1
        o = data[u] if u < length else 0; u += 1
        l = data[u] if u < length else 0; u += 1
        s = (t << 16) | (o << 8) | l
        v += (
            _B64[(s >> 18) & 63]
            + _B64[(s >> 12) & 63]
            + _B64[(s >> 6)  & 63]
            + _B64[63 & s]
        )
    d = length % 3
    # Trim trailing encoded-zeros and append real padding
    return (v[:d - 3] if d else v) + "===" [d if d else 3:]


# ── Custom base64 decode (JS: inner of p) ────────────────────────────────────

def _b64_decode(s: str) -> list:
    """
    JS p() inner decode — uses _B64.indexOf() so '=' → 64 (padding sentinel).
    Equivalent to standard base64 decode for normal inputs.
    """
    d, u = 0, []
    s = str(s)
    while d < len(s):
        i_ = _B64.index(s[d]); d += 1
        n_ = _B64.index(s[d]); d += 1
        r_ = _B64.index(s[d]); d += 1
        a_ = _B64.index(s[d]); d += 1
        sv = (i_ << 18) | (n_ << 12) | (r_ << 6) | a_
        u.append((sv >> 16) & 255)
        if r_ != 64:
            u.append((sv >> 8) & 255)
            if a_ != 64:
                u.append(sv & 255)
    return u


# ── h: XOR byte array with token (JS: h) ────────────────────────────────────

def _xor_bytes(token: str, data: list) -> bytes:
    """JS h = (e, t) => t.map((byte, i) => byte ^ f(e, i))"""
    return bytes(byte ^ _f(token, i) for i, byte in enumerate(data))


# ── Build ?key= param  (JS: C(y(token, g(kids[0])))) ────────────────────────

def build_key_param(token: str, kid_hex: str) -> str:
    """
    Encodes the KID for the get-otp request:
      1. XOR each char of kid_hex string with token cyclically  [JS: y inner]
      2. Custom base64 encode the XOR'd byte array              [JS: m()]
      3. UTF-16LE hex encode each char of that base64 string    [JS: C()]

    The resulting string is what goes in ?key=<here>&isEncoded=true
    """
    # Step 1+2: y(token, kid_hex)
    xored = [ord(ch) ^ _f(token, i) for i, ch in enumerate(kid_hex)]
    b64   = _b64_encode(xored)

    # Step 3: C() — each char → 4 hex digits (UTF-16LE)
    return "".join(("000" + hex(ord(ch))[2:])[-4:] for ch in b64)


# ── Decode OTP → AES key hex  (JS: p(token, otp) + btoa/hex dance) ──────────

def decode_otp(token: str, otp: str) -> str:
    """
    Recovers the raw AES-128 decryption key from the OTP string:
      1. Custom base64 decode the OTP                           [JS: p inner]
      2. XOR decoded bytes with token                           [JS: h()]
      3. The XOR result is ASCII hex chars (e.g. "cafb22d7...")
         which represent the actual 16-byte key.
      4. Return the inner hex string (for mp4decrypt / shaka-packager)

    Note: The JS getLicense handler takes p()'s output (ASCII hex string)
    and converts it to raw bytes via regex: r.replace(/([\\da-fA-F]{2}) ?/g, '0x$1 ')
    then btoa() → base64url for the EME session.update() call.
    For decryption tools we need the 32-char hex string directly.
    """
    decoded = _b64_decode(otp)
    key_bytes = _xor_bytes(token, decoded)
    # key_bytes are ASCII hex chars → decode one more level
    ascii_hex = key_bytes.decode("ascii", errors="replace")
    try:
        # Validate it's a proper hex string representing 16 bytes
        raw = bytes.fromhex(ascii_hex)
        if len(raw) == 16:
            return ascii_hex
    except ValueError:
        pass
    # Fallback: return as-is hex (shouldn't normally happen)
    return key_bytes.hex()


# ── MPD parsing (shared) ─────────────────────────────────────────────────────

def _parse_mpd(mpd: str) -> tuple:
    """Extract kid_hex and pssh from MPD XML text."""
    pssh_m = re.search(r"<cenc:pssh>(.*?)</cenc:pssh>", mpd)
    kid_m  = re.search(r'default_KID="([\S-]+)"', mpd)
    if not kid_m:
        raise ValueError("No default_KID in MPD — is this a ClearKey stream?")
    pssh    = pssh_m.group(1) if pssh_m else "(not found)"
    kid_hex = kid_m.group(1).replace("-", "")
    return kid_hex, pssh


def read_local_mpd(path: str) -> tuple:
    """Read MPD from a local file."""
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return _parse_mpd(f.read())


async def fetch_remote_mpd(mpd_url: str) -> tuple:
    """Download MPD from a URL."""
    async with httpx.AsyncClient(follow_redirects=True, timeout=15) as client:
        res = await client.get(mpd_url)
        res.raise_for_status()
        return _parse_mpd(res.text)


async def get_mpd_kid(source: str) -> tuple:
    """
    Auto-detect: if source is an existing file path → read local,
    otherwise treat as URL and download.
    """
    if os.path.isfile(source):
        print(f"      (reading local file: {source})")
        return read_local_mpd(source)
    else:
        print(f"      (downloading: {source})")
        return await fetch_remote_mpd(source)


# ── get-otp API call ─────────────────────────────────────────────────────────

async def fetch_otp(token: str, kid_hex: str, api_base: str) -> str:
    """
    Calls /v1/videos/get-otp with the encoded KID and returns the OTP string.
    """
    key_param = build_key_param(token, kid_hex)
    url = f"{api_base}/v1/videos/get-otp?key={key_param}&isEncoded=true"

    headers = {
        "authorization": f"Bearer {token}",
        "client-type":   "WEB",
        "client-version": "201",
        "content-type":  "application/json",
        "user-agent":    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    }

    async with httpx.AsyncClient(headers=headers, timeout=15) as client:
        resp = await client.get(url)
        resp.raise_for_status()
        data = resp.json()

    if not data.get("success") or not data.get("data", {}).get("otp"):
        raise ValueError(f"get-otp returned failure: {data}")

    return data["data"]["otp"]


# ── register-session token fetch ─────────────────────────────────────────────

async def fetch_token_from_session(api_base: str, username: str, password: str) -> str:
    """
    POST to register-session to get a fresh Bearer token.
    Intercept this call in DevTools to find the right payload if this changes.
    """
    url = f"{api_base}/uxncc-be-go/video-stats/v1/register-session"
    headers = {
        "content-type": "application/json",
        "client-type":  "WEB",
        "client-version": "201",
        "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    }
    payload = {"username": username, "password": password}
    async with httpx.AsyncClient(headers=headers, timeout=15) as client:
        resp = await client.post(url, json=payload)
        resp.raise_for_status()
        data = resp.json()
    token = (
        data.get("data", {}).get("token")
        or data.get("token")
        or data.get("data", {}).get("accessToken")
    )
    if not token:
        raise ValueError(f"Could not find token in register-session response: {data}")
    return token


# ── Full pipeline ─────────────────────────────────────────────────────────────

async def extract_key(mpd_source: str, token: str, api_base: str) -> str:
    """
    Full pipeline → returns 'kid_hex:key_hex' string.
    mpd_source can be a local file path OR a remote URL.
    """
    print("\n[1/3] Reading MPD...")
    kid_hex, pssh = await get_mpd_kid(mpd_source)
    print(f"      KID  : {kid_hex}")
    print(f"      PSSH : {pssh}")

    print("[2/3] Fetching OTP from server...")
    otp = await fetch_otp(token, kid_hex, api_base)
    print(f"      OTP  : {otp}")

    print("[3/3] Deriving decryption key...")
    key_hex = decode_otp(token, otp)
    print(f"      KEY  : {key_hex}")

    return f"{kid_hex}:{key_hex}"


# ── CLI ──────────────────────────────────────────────────────────────────────

def prompt(label: str, default: str) -> str:
    if default:
        val = input(f"{label} [{default[:60]}{'...' if len(default) > 60 else ''}]: ").strip()
    else:
        val = input(f"{label}: ").strip()
    return val or default


async def main():
    print("╔══════════════════════════════════════════╗")
    print("║   PW Live ClearKey Extractor             ║")
    print("╚══════════════════════════════════════════╝")
    print()

    # ── Token ──
    token = prompt("Bearer token (or press Enter to fetch via login)", DEFAULT_TOKEN)
    if not token:
        print("\n  No token provided — fetching via register-session...")
        username = input("  PW username/phone: ").strip()
        password = input("  PW password: ").strip()
        api_tmp  = prompt("  API base", DEFAULT_API)
        try:
            token = await fetch_token_from_session(api_tmp, username, password)
            print(f"  Token obtained: {token[:40]}...")
        except Exception as e:
            print(f"  Failed to fetch token: {e}")
            sys.exit(1)

    # ── MPD source ──
    print()
    print("MPD source — enter a local file path (e.g. master.mpd) OR a remote URL.")
    mpd_source = prompt("MPD path/URL", DEFAULT_MPD_PATH or DEFAULT_MPD_URL)
    if not mpd_source:
        print("Error: MPD source is required.")
        sys.exit(1)

    api = prompt("API base", DEFAULT_API)

    # ── Run ──
    try:
        result = await extract_key(mpd_source, token, api)
    except Exception as e:
        print(f"\nError: {e}")
        sys.exit(1)

    print(f"\n{'═'*52}")
    print(f"  KID:KEY  →  {result}")
    print(f"{'═'*52}")

    enc = input("\nEncrypted segment path to decrypt (blank to skip): ").strip()
    if enc:
        base, _, ext = enc.rpartition(".")
        out = f"{base}_dec.{ext or 'mp4'}"
        print(f"\nRun:\n  mp4decrypt --key {result} \"{enc}\" \"{out}\"")


if __name__ == "__main__":
    asyncio.run(main())