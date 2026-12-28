#!/usr/bin/env python3
"""Surgical, idempotent Chromium DataPack v5 rebrander for TitaniumOS."""

from __future__ import annotations

import argparse
import gzip
import io
import re
import struct
import subprocess
from pathlib import Path
from PIL import Image

PAK_VERSION = 5
UTF8_ENCODING = 1

# Exact resource IDs verified on Ash-Chrome R161 (amd64-titanium)
# 11278/11280/37236 are Ash shelf / browser icons; 11241 is the Google-colored
# 3x3 Apps shortcut icon; 11265 is the Google Play logo; 11346 is the Google
# wordmark; 47220 is IDR_LOGIN_DEFAULT_USER.
CHROME_100_PNG_MAP = {
    11241: ("icon_16.png", (16, 16)),
    11265: ("icon_80.png", (80, 80)),
    11278: ("icon_32.png", (32, 32)),
    11280: ("icon_16.png", (16, 16)),
    11346: ("wordmark_90x34.png", (90, 34)),
    37236: ("icon_16.png", (16, 16)),
    47220: ("avatar_384.png", (384, 384)),  # IDR_LOGIN_DEFAULT_USER
}

CHROME_200_PNG_MAP = {
    11241: ("icon_32.png", (32, 32)),
    11265: ("icon_160.png", (160, 160)),
    11278: ("icon_64.png", (64, 64)),
    11280: ("icon_32.png", (32, 32)),
    11346: ("wordmark_180x68.png", (180, 68)),
    37236: ("icon_32.png", (32, 32)),
    47220: ("avatar_384.png", (384, 384)),  # IDR_LOGIN_DEFAULT_USER
}

RESOURCES_PNG_MAP = {
    11185: ("icon_16.png", (16, 16)),
    11186: ("icon_24.png", (24, 24)),
    11189: ("icon_32.png", (32, 32)),
    11150: ("icon_64.png", (64, 64)),    # alias 11187 -> 11150
    11151: ("icon_128.png", (128, 128)), # alias 11188 -> 11151
    11190: ("icon_192.png", (192, 192)),
    11152: ("icon_256.png", (256, 256)),
}

RESOURCES_SVG_MAP = {
    11154: ("product_logo_256.svg", b"<svg"),
    11155: ("product_logo_160.svg", b"<svg"),
    11206: ("product_logo_528.svg", b"<svg"),
    18302: ("google_g_32.svg", b"<svg"),
    29561: ("card_chrome_product.svg", b"card_chrome_product"),
    51897: ("chrome_logo_dark.svg", b"<svg"),
    52371: ("cloud_drive_16.svg", b"<svg"),
    52431: ("ntp_logo_272x92.svg", b"<svg"),
}

MULTIDEVICE_GOOGLE_G_RID = 28698
TITANIUM_ICONSET_GOOGLE_G = (
    '<g id="google-g" fill="none">'
    '<g transform="scale(0.5)">'
    '<polygon points="32,4 56,18 56,46 32,60 8,46 8,18" fill="#1f4e79" stroke="#6ea8de" stroke-width="3"/>'
    '<polygon points="32,12 49,22 49,42 32,52 15,42 15,22" fill="#141922" stroke="#9aa7b8" stroke-width="2"/>'
    '<path d="M21 25h22v4.5h-8.5V43h-5V29.5H21V25z" fill="#eef2f7"/>'
    '<circle cx="43.5" cy="39.5" r="2.5" fill="#4cc38a"/>'
    '</g></g>'
)

# Patterns masked BEFORE string replacement so URLs, tags, ICU syntax,
# legal notices, technical identifiers, and material/color prose are preserved.
PROTECTED_SPAN_RE = re.compile(
    r"(?:"
    r"(?:chrome|chrome-extension|chrome-untrusted|chrome-search|https?|file)://[^\s\"'<>]+"
    r"|\b[a-z0-9.-]+\.google\.com(?:/[^\s\"'<>]*)?"
    r"|\bg\.co/[^\s\"'<>.,;:!?)]+"
    r"|(?:<a[^>]*>)?Chromium(?:</a>)?\s+open\s+source\s+project"
    r"|<[^>]+>"
    r"|\$i18n\{[^}]+\}"
    r"|\$[0-9]+"
    r"|\{[A-Z0-9_]+\s*,\s*(?:plural|select|selectordinal)\s*,"
    r"|\b[a-z0-9_-]+\s*\{"
    r"|\{[0-9]+,[^}]+\}"
    r"|\b(?:chromedriver|chromoting|chromevox_[a-z0-9_]+|chromevox-[a-z0-9_-]+|chromeosflex_[a-z0-9_]*|chromeos-[a-z0-9_-]+|chrome-[a-z0-9_-]+|chrome_[a-z0-9_]+|chromium_[a-z0-9_]+)\b"
    r"|\bchrome\s+(?:spheres?|architectural|finish|plated|metallic)\b"
    r"|\bThe\s+Chromium(?:\s*OS)?\s+Authors\b"
    r"|\bGoogle\s+(?:LLC|Inc\.?)\b"
    r")",
    re.IGNORECASE,
)

# Longest-first word-boundary substitutions applied only to unmasked prose spans.
BRAND_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bGoogle\s+Chrome\s*OS\s+Flex\b", re.IGNORECASE), "TitaniumOS"),
    (re.compile(r"\bChrome\s*OS\s+Flex\b", re.IGNORECASE), "TitaniumOS"),
    (re.compile(r"\bGoogle\s+Chrome\s*OS\b", re.IGNORECASE), "TitaniumOS"),
    (re.compile(r"\bChromium\s*OS\b", re.IGNORECASE), "TitaniumOS"),
    (re.compile(r"\bChrome\s*OS\b", re.IGNORECASE), "TitaniumOS"),
    (re.compile(r"\bChromebook\s+Plus\b"), "TitaniumOS Device"),
    (re.compile(r"\bchromebook\s+plus\b", re.IGNORECASE), "TitaniumOS device"),
    (re.compile(r"\bChromebooks\b", re.IGNORECASE), "TitaniumOS devices"),
    (re.compile(r"\bChromebook\b", re.IGNORECASE), "TitaniumOS device"),
    (re.compile(r"\bChromeVox\s+screen\s+reader\b"), "Screen Reader"),
    (re.compile(r"\bchromevox\s+screen\s+reader\b", re.IGNORECASE), "screen reader"),
    (re.compile(r"\bChromeVox\b"), "Screen Reader"),
    (re.compile(r"\bchromevox\b", re.IGNORECASE), "screen reader"),
    (re.compile(r"\bChromecast\s+devices\b"), "Cast devices"),
    (re.compile(r"\bchromecast\s+devices\b", re.IGNORECASE), "cast devices"),
    (re.compile(r"\bChromecast\s+device\b"), "Cast device"),
    (re.compile(r"\bchromecast\s+device\b", re.IGNORECASE), "cast device"),
    (re.compile(r"\bChromecasts\b"), "Cast devices"),
    (re.compile(r"\bchromecasts\b", re.IGNORECASE), "cast devices"),
    (re.compile(r"\bChromecast\b"), "Cast device"),
    (re.compile(r"\bchromecast\b", re.IGNORECASE), "cast device"),
    (re.compile(r"\bYou\s+and\s+Google\b"), "User & Account"),
    (re.compile(r"\bGoogle\s+Account\s+password\b"), "local account password"),
    (re.compile(r"\bGoogle\s+Accounts\b"), "Local Accounts"),
    (re.compile(r"\bGoogle\s+Account\b"), "Local Account"),
    (re.compile(r"\bGoogle\s+accounts\b"), "local accounts"),
    (re.compile(r"\bGoogle\s+account\b"), "local account"),
    (re.compile(r"\bGoogle\s+Password\s+Manager\b"), "Password Manager"),
    (re.compile(r"\bGoogle\s+Safe\s+Browsing\b"), "Safe Browsing"),
    (re.compile(r"\bGoogle\s+Wallet\b"), "Digital Wallet"),
    (re.compile(r"\bGoogle\s+Pay\b"), "Payment Service"),
    (re.compile(r"\bGoogle\s+Play\s+Store\b"), "App Store"),
    (re.compile(r"\bGoogle\s+Play\b"), "App Store"),
    (re.compile(r"\bGoogle\s+Drive\b"), "Cloud Drive"),
    (re.compile(r"\bGoogle\s+Search\b"), "Web Search"),
    (re.compile(r"\bGoogle\s+Lens\b"), "Visual Search"),
    (re.compile(r"\bGoogle\s+Assistant\b"), "Voice Assistant"),
    (re.compile(r"\bGoogle\s+AI\b"), "Cloud AI"),
    (re.compile(r"\bGoogle\s+Translate\b"), "Translation Service"),
    (re.compile(r"\bGoogle\s+Photos\b"), "Cloud Photos"),
    (re.compile(r"\bGoogle\s+Docs\b"), "Cloud Docs"),
    (re.compile(r"\bGoogle\s+Sheets\b"), "Cloud Sheets"),
    (re.compile(r"\bGoogle\s+Slides\b"), "Cloud Slides"),
    (re.compile(r"\bGoogle\s+Calendar\b"), "Cloud Calendar"),
    (re.compile(r"\bGoogle\s+Contacts\b"), "Cloud Contacts"),
    (re.compile(r"\bGoogle\s+Cloud\b(?!\s+(?:Drive|Photos|Docs|Sheets|Slides|Calendar|Contacts|AI)\b)"), "Cloud"),
    (re.compile(r"\bGoogle\s+Workspace\b"), "Enterprise Workspace"),
    (re.compile(r"\bGoogle\s+Admin\b"), "System Admin"),
    (re.compile(r"\bGoogle\s+API\s+keys\b"), "Upstream API keys"),
    (re.compile(r"\bGoogle\s+services\b"), "cloud services"),
    (re.compile(r"\bGoogle\s+products\b"), "external services"),
    (re.compile(r"\bGoogle\s+apps\b"), "external apps"),
    (re.compile(r"\bGoogle\s+servers\b"), "remote servers"),
    (re.compile(r"\bGoogle\s+Privacy\s+Policy\b"), "Privacy Policy"),
    (re.compile(r"\bGoogle\s+Terms\s+of\s+Service\b"), "Terms of Service"),
    (re.compile(r"\bGoogle\s+Help\b"), "Help"),
    (re.compile(r"\bGoogle\s+Support\b"), "Support"),
    (re.compile(r"\bChrome\s+Web\s+Store\b"), "Extension Store"),
    (re.compile(r"\bChrome\s+Sync\b"), "Sync"),
    (re.compile(r"\bSigned\s+in\s+to\s+Google\b"), "Signed in"),
    (re.compile(r"\bSign\s+in\s+to\s+Google\b"), "Sign in"),
    (re.compile(r"\bSearch\s+Google\b"), "Search the web"),
    (re.compile(r"\b(?:Google\s+)?Chrome\s+Browsers\b"), "Browsers"),
    (re.compile(r"\b(?:Google\s+)?Chrome\s+browsers\b"), "browsers"),
    (re.compile(r"\b(?:google\s+)?chrome\s+browsers\b"), "browsers"),
    (re.compile(r"\b(?:Google\s+)?Chrome\s+Browser\b"), "Browser"),
    (re.compile(r"\b(?:Google\s+)?Chrome\s+browser\b"), "Browser"),
    (re.compile(r"\b(?:google\s+)?chrome\s+browser\b"), "browser"),
    (
        re.compile(
            r"\b(?:Google\s+)?Chrome\s+((?i:tabs?|windows?|profiles?|extensions?|settings|passwords?|cookies?|data|stuff|info|safety\s+check))\b"
        ),
        r"Browser \1",
    ),
    (
        re.compile(
            r"\b(?:google\s+)?chrome\s+((?i:tabs?|windows?|profiles?|extensions?|settings|passwords?|cookies?|data|stuff|info|safety\s+check))\b"
        ),
        r"browser \1",
    ),
    (re.compile(r"\bGoogle\s+Chrome\b"), "Browser"),
    (re.compile(r"\bgoogle\s+chrome\b"), "browser"),
    (re.compile(r"\bChromium\b"), "Browser"),
    (re.compile(r"\bchromium\b"), "browser"),
    (re.compile(r"\bChrome\b"), "Browser"),
    (re.compile(r"\bchrome\b"), "browser"),
    (re.compile(r"\bGoogle['\u2019]s\b"), "external"),
    (re.compile(r"\bto\s+Google\b"), "to external servers"),
    (re.compile(r"\bfrom\s+Google\b"), "from external servers"),
    (re.compile(r"\bby\s+Google\b"), "externally"),
    (re.compile(r"\bwith\s+Google\b"), "with external services"),
]

TAG_RE = re.compile(r"<[^>]+>")
PLACEHOLDER_RE = re.compile(r"\$i18n\{[^}]+\}|\$[0-9]+")
URL_RE = re.compile(r"(?:chrome|chrome-extension|chrome-untrusted|chrome-search|https?|file)://[^\s\"'<>]+", re.I)


def parse_datapack_v5(data: bytes) -> tuple[int, list[tuple[int, bytes]], list[tuple[int, int]]]:
    """Parse DataPack v5 returning (encoding, sorted [(rid, bytes)], [(alias_id, target_rid)])."""
    if len(data) < 12:
        raise ValueError(f"DataPack too small: {len(data)} bytes")
    version, encoding, _pad, resource_count, alias_count = struct.unpack_from("<IB3sHH", data, 0)
    if version != PAK_VERSION:
        raise ValueError(f"Unsupported DataPack version {version}; expected {PAK_VERSION}")
    min_size = 12 + (resource_count + 1) * 6 + alias_count * 4
    if len(data) < min_size:
        raise ValueError(f"DataPack truncated: {len(data)} < {min_size} bytes")

    index_off = 12
    entries: list[tuple[int, int]] = []
    for i in range(resource_count + 1):
        rid, foff = struct.unpack_from("<HI", data, index_off + i * 6)
        entries.append((rid, foff))

    alias_off = index_off + (resource_count + 1) * 6
    raw_aliases: list[tuple[int, int]] = []
    for i in range(alias_count):
        aid, eidx = struct.unpack_from("<HH", data, alias_off + i * 4)
        raw_aliases.append((aid, eidx))

    items: list[tuple[int, bytes]] = []
    for i in range(resource_count):
        rid, start = entries[i]
        _, end = entries[i + 1]
        if end < start or end > len(data):
            raise ValueError(f"Corrupt offset range for rid={rid}: {start}..{end}")
        items.append((rid, data[start:end]))

    aliases: list[tuple[int, int]] = []
    for aid, eidx in raw_aliases:
        if eidx >= resource_count:
            raise ValueError(f"Alias {aid} points to out-of-range index {eidx}")
        aliases.append((aid, items[eidx][0]))

    return encoding, items, aliases


def build_datapack_v5(encoding: int, items: list[tuple[int, bytes]], aliases: list[tuple[int, int]]) -> bytes:
    """Serialize DataPack v5 with sorted resource IDs and remapped alias indices."""
    sorted_items = sorted(items, key=lambda pair: pair[0])
    rid_to_idx = {rid: idx for idx, (rid, _) in enumerate(sorted_items)}
    sorted_aliases = sorted(aliases, key=lambda pair: pair[0])

    resource_count = len(sorted_items)
    alias_count = len(sorted_aliases)
    data_offset = 12 + (resource_count + 1) * 6 + alias_count * 4

    header = struct.pack("<IB3sHH", PAK_VERSION, encoding, b"\x00\x00\x00", resource_count, alias_count)
    index_parts: list[bytes] = []
    payload_parts: list[bytes] = []
    cur = data_offset
    for rid, payload in sorted_items:
        index_parts.append(struct.pack("<HI", rid, cur))
        payload_parts.append(payload)
        cur += len(payload)
    index_parts.append(struct.pack("<HI", 0, cur))

    alias_parts: list[bytes] = []
    for aid, target_rid in sorted_aliases:
        if target_rid not in rid_to_idx:
            raise ValueError(f"Alias {aid} targets missing rid {target_rid}")
        alias_parts.append(struct.pack("<HH", aid, rid_to_idx[target_rid]))

    out = b"".join([header, *index_parts, *alias_parts, *payload_parts])

    # Round-trip structural verification
    v_enc, v_items, v_aliases = parse_datapack_v5(out)
    if v_enc != encoding or len(v_items) != resource_count or len(v_aliases) != alias_count:
        raise AssertionError("DataPack v5 round-trip verification failed")
    return out


def rebrand_text_entry(text: str) -> str:
    """Replace user-facing Chromium/ChromeOS terms while preserving protected spans."""
    masked: list[str] = []

    def _mask(match: re.Match[str]) -> str:
        token = f"\x00MASK{len(masked)}\x00"
        masked.append(match.group(0))
        return token

    work = PROTECTED_SPAN_RE.sub(_mask, text)
    for pat, repl in BRAND_RULES:
        work = pat.sub(repl, work)

    def _unmask(match: re.Match[str]) -> str:
        return masked[int(match.group(1))]

    rebuilt = re.sub(r"\x00MASK(\d+)\x00", _unmask, work)

    if rebuilt != text:
        if TAG_RE.findall(rebuilt) != TAG_RE.findall(text):
            raise AssertionError(f"HTML tag mismatch after rebrand: {text!r} -> {rebuilt!r}")
        if PLACEHOLDER_RE.findall(rebuilt) != PLACEHOLDER_RE.findall(text):
            raise AssertionError(f"Placeholder mismatch after rebrand: {text!r} -> {rebuilt!r}")
        if URL_RE.findall(rebuilt) != URL_RE.findall(text):
            raise AssertionError(f"URL mismatch after rebrand: {text!r} -> {rebuilt!r}")
        if rebuilt.count("{") != text.count("{") or rebuilt.count("}") != text.count("}"):
            raise AssertionError(f"Brace imbalance after rebrand: {text!r} -> {rebuilt!r}")
    return rebuilt


def rebrand_en_us_pak(pak_path: Path) -> int:
    """Rebrand locales/en-US.pak (preserving outer gzip and inner zstd/binary entries)."""
    raw = pak_path.read_bytes()
    is_gzip = raw[:2] == b"\x1f\x8b"
    data = gzip.decompress(raw) if is_gzip else raw

    encoding, items, aliases = parse_datapack_v5(data)
    if encoding != UTF8_ENCODING:
        raise ValueError(f"{pak_path} expected UTF-8 encoding=1, got {encoding}")

    changed = 0
    new_items: list[tuple[int, bytes]] = []
    for rid, payload in items:
        # Leave inner zstd (e.g. rid=31420), gzip, or brotli payloads untouched
        if payload[:4] == b"\x28\xb5\x2f\xfd" or payload[:2] == b"\x1f\x8b":
            new_items.append((rid, payload))
            continue
        try:
            orig_text = payload.decode("utf-8")
        except UnicodeDecodeError:
            new_items.append((rid, payload))
            continue

        new_text = rebrand_text_entry(orig_text)
        if new_text != orig_text:
            changed += 1
        new_items.append((rid, new_text.encode("utf-8")))

    repacked = build_datapack_v5(encoding, new_items, aliases)
    out_bytes = gzip.compress(repacked, compresslevel=9, mtime=0) if is_gzip else repacked
    # Verify outer gzip round-trip
    if is_gzip:
        parse_datapack_v5(gzip.decompress(out_bytes))
    tmp_path = pak_path.with_suffix(pak_path.suffix + ".tmp")
    tmp_path.write_bytes(out_bytes)
    tmp_path.replace(pak_path)
    return changed


def rebrand_percent_pak(pak_path: Path, png_map: dict[int, tuple[str, tuple[int, int]]], assets_dir: Path) -> int:
    """Replace exact-dimension product logos and user avatar PNGs in chrome_*_percent.pak."""
    data = pak_path.read_bytes()
    encoding, items, aliases = parse_datapack_v5(data)
    item_dict = dict(items)

    replaced = 0
    for rid, (filename, expected_size) in png_map.items():
        if rid not in item_dict:
            raise KeyError(f"Expected resource id {rid} missing from {pak_path}")
        cur_payload = item_dict[rid]
        if cur_payload[:8] != b"\x89PNG\r\n\x1a\n":
            raise ValueError(f"Resource id {rid} in {pak_path} is not a PNG")
        cur_img = Image.open(io.BytesIO(cur_payload))
        if cur_img.size != expected_size:
            raise ValueError(
                f"Resource id {rid} in {pak_path} size mismatch: expected {expected_size}, got {cur_img.size}"
            )
        new_bytes = (assets_dir / "logos" / filename).read_bytes()
        new_img = Image.open(io.BytesIO(new_bytes))
        if new_img.size != expected_size:
            raise ValueError(f"Replacement {filename} size {new_img.size} != {expected_size}")
        item_dict[rid] = new_bytes
        replaced += 1

    repacked = build_datapack_v5(encoding, list(item_dict.items()), aliases)
    pak_path.write_bytes(repacked)
    return replaced


def zstd_compress_chrome_frame(payload: bytes) -> bytes:
    """Compress payload into a single-segment, content-size, checksum-free zstd frame."""
    res = subprocess.run(
        ["zstd", "-c", "-q", "--no-check", "-19", f"--stream-size={len(payload)}"],
        input=payload,
        capture_output=True,
        check=True,
    )
    frame = res.stdout
    roundtrip = subprocess.run(["zstd", "-d", "-q", "--stdout"], input=frame, capture_output=True, check=True).stdout
    if roundtrip != payload:
        raise AssertionError("zstd round-trip mismatch")
    return frame


def replace_svg_group_by_id(svg_text: str, group_id: str, replacement: str) -> tuple[str, int]:
    """Replace every `<g ... id="<group_id>" ...>...</g>` balancing nested `<g>` tags."""
    open_re = re.compile(rf'<g\b[^>]*\bid="{re.escape(group_id)}"[^>]*>', re.DOTALL)
    token_re = re.compile(r"<(/?)g\b([^>]*?)(/?)>", re.DOTALL)
    out: list[str] = []
    pos = 0
    matches = 0
    while True:
        m = open_re.search(svg_text, pos)
        if m is None:
            out.append(svg_text[pos:])
            break
        start = m.start()
        if m.group(0).rstrip().endswith("/>"):
            end = m.end()
        else:
            depth = 1
            scan = m.end()
            end = -1
            for tok in token_re.finditer(svg_text, scan):
                is_close = bool(tok.group(1))
                is_self_closing = bool(tok.group(3))
                if is_close:
                    depth -= 1
                elif not is_self_closing:
                    depth += 1
                if depth == 0:
                    end = tok.end()
                    break
            if end < 0:
                raise ValueError(f'Unclosed <g id="{group_id}"> element in SVG iconset')
        out.append(svg_text[pos:start])
        out.append(replacement)
        pos = end
        matches += 1
    return "".join(out), matches


def rebrand_resources_pak(pak_path: Path, assets_dir: Path) -> tuple[int, int]:
    """Replace targeted product logo PNGs and zstd-compressed SVGs in resources.pak."""
    data = pak_path.read_bytes()
    encoding, items, aliases = parse_datapack_v5(data)
    item_dict = dict(items)

    png_replaced = 0
    for rid, (filename, expected_size) in RESOURCES_PNG_MAP.items():
        if rid not in item_dict:
            raise KeyError(f"Expected resource id {rid} missing from {pak_path}")
        cur_payload = item_dict[rid]
        if cur_payload[:8] != b"\x89PNG\r\n\x1a\n":
            raise ValueError(f"Resource id {rid} in {pak_path} is not a PNG")
        cur_img = Image.open(io.BytesIO(cur_payload))
        if cur_img.size != expected_size:
            raise ValueError(
                f"Resource id {rid} in {pak_path} size mismatch: expected {expected_size}, got {cur_img.size}"
            )
        new_bytes = (assets_dir / "logos" / filename).read_bytes()
        new_img = Image.open(io.BytesIO(new_bytes))
        if new_img.size != expected_size:
            raise ValueError(f"Replacement {filename} size {new_img.size} != {expected_size}")
        item_dict[rid] = new_bytes
        png_replaced += 1

    svg_replaced = 0
    for rid, (svg_name, marker) in RESOURCES_SVG_MAP.items():
        if rid not in item_dict:
            raise KeyError(f"Expected resource id {rid} missing from {pak_path}")
        cur_payload = item_dict[rid]
        is_zstd = cur_payload[:4] == b"\x28\xb5\x2f\xfd"
        if is_zstd:
            decomp = subprocess.run(
                ["zstd", "-d", "-q", "--stdout"], input=cur_payload, capture_output=True, check=True
            ).stdout
        else:
            decomp = cur_payload
        if b"<svg" not in decomp and marker not in decomp:
            raise ValueError(f"Unexpected payload for rid={rid} in {pak_path}")
        new_svg = (assets_dir / "logos" / svg_name).read_bytes()
        item_dict[rid] = zstd_compress_chrome_frame(new_svg) if is_zstd else new_svg
        svg_replaced += 1

    # Surgically replace only the <g id="google-g"> group inside multidevice-setup-icons-32
    if MULTIDEVICE_GOOGLE_G_RID not in item_dict:
        raise KeyError(f"Expected resource id {MULTIDEVICE_GOOGLE_G_RID} missing from {pak_path}")
    iconset_payload = item_dict[MULTIDEVICE_GOOGLE_G_RID]
    iconset_is_zstd = iconset_payload[:4] == b"\x28\xb5\x2f\xfd"
    if iconset_is_zstd:
        iconset_text = subprocess.run(
            ["zstd", "-d", "-q", "--stdout"], input=iconset_payload, capture_output=True, check=True
        ).stdout.decode("utf-8")
    else:
        iconset_text = iconset_payload.decode("utf-8")
    updated_iconset, g_matches = replace_svg_group_by_id(
        iconset_text, "google-g", TITANIUM_ICONSET_GOOGLE_G
    )
    if g_matches != 1:
        raise ValueError(
            f"Expected exactly 1 <g id=\"google-g\"> match in rid={MULTIDEVICE_GOOGLE_G_RID}, got {g_matches}"
        )
    updated_iconset_bytes = updated_iconset.encode("utf-8")
    item_dict[MULTIDEVICE_GOOGLE_G_RID] = (
        zstd_compress_chrome_frame(updated_iconset_bytes) if iconset_is_zstd else updated_iconset_bytes
    )
    svg_replaced += 1

    repacked = build_datapack_v5(encoding, list(item_dict.items()), aliases)
    pak_path.write_bytes(repacked)
    return png_replaced, svg_replaced


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chrome-dir", required=True, type=Path)
    parser.add_argument("--assets-dir", required=True, type=Path)
    args = parser.parse_args()

    en_pak = args.chrome_dir / "locales" / "en-US.pak"
    en_gb_pak = args.chrome_dir / "locales" / "en-GB.pak"
    p100 = args.chrome_dir / "chrome_100_percent.pak"
    p200 = args.chrome_dir / "chrome_200_percent.pak"
    res_pak = args.chrome_dir / "resources.pak"

    en_changes = rebrand_en_us_pak(en_pak)
    en_gb_changes = rebrand_en_us_pak(en_gb_pak) if en_gb_pak.is_file() else 0
    c100_changes = rebrand_percent_pak(p100, CHROME_100_PNG_MAP, args.assets_dir)
    c200_changes = rebrand_percent_pak(p200, CHROME_200_PNG_MAP, args.assets_dir)
    res_pngs, res_svgs = rebrand_resources_pak(res_pak, args.assets_dir)

    print(
        f"rebrand_chrome_paks: en-US={en_changes} strings, en-GB={en_gb_changes} strings, "
        f"100%={c100_changes} PNGs, 200%={c200_changes} PNGs, "
        f"resources={res_pngs} PNGs + {res_svgs} SVGs"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
