#!/usr/bin/env python3
"""Surgical, idempotent Chromium DataPack v5 & rootfs rebrander for TitaniumOS."""

from __future__ import annotations

import argparse
import gzip
import io
import json
import re
import shutil
import struct
import subprocess
from pathlib import Path
from PIL import Image

PAK_VERSION = 5
UTF8_ENCODING = 1

# Exact resource IDs verified on Ash-Chrome R162 (amd64-titanium)
# 11277/11279/37216 are Ash shelf / browser icons; 11241 is the Google-colored
# 3x3 Apps shortcut icon; 11265 is the Google Play logo; 11320/11341/11345 are
# 24/32/64px Chromium wheel logos (current-channel-logo & About); 11346 is the
# Google wordmark; 37214/37215 are IDR_PRODUCT_LOGO / IDR_PRODUCT_LOGO_WHITE;
# 47120 is IDR_LOGIN_DEFAULT_USER.
CHROME_100_PNG_MAP = {
    11241: ("icon_16.png", (16, 16)),
    11265: ("icon_80.png", (80, 80)),
    11277: ("icon_32.png", (32, 32)),
    11279: ("icon_16.png", (16, 16)),
    11320: ("icon_24.png", (24, 24)),
    11341: ("icon_32.png", (32, 32)),
    11345: ("icon_64.png", (64, 64)),
    11346: ("wordmark_90x34.png", (90, 34)),
    37214: ("wordmark_171x32_light.png", (171, 32)),
    37215: ("wordmark_171x32_dark.png", (171, 32)),
    37216: ("icon_16.png", (16, 16)),
    47120: ("avatar_384.png", (384, 384)),  # IDR_LOGIN_DEFAULT_USER
}

CHROME_200_PNG_MAP = {
    11241: ("icon_32.png", (32, 32)),
    11265: ("icon_160.png", (160, 160)),
    11277: ("icon_64.png", (64, 64)),
    11279: ("icon_32.png", (32, 32)),
    11320: ("icon_48.png", (48, 48)),
    11341: ("icon_64.png", (64, 64)),
    11345: ("icon_128.png", (128, 128)),
    11346: ("wordmark_180x68.png", (180, 68)),
    37214: ("wordmark_342x64_light.png", (342, 64)),
    37215: ("wordmark_342x64_dark.png", (342, 64)),
    37216: ("icon_32.png", (32, 32)),
    47120: ("avatar_384.png", (384, 384)),  # IDR_LOGIN_DEFAULT_USER
}

RESOURCES_PNG_MAP = {
    11185: ("icon_16.png", (16, 16)),
    11186: ("icon_24.png", (24, 24)),
    11189: ("icon_32.png", (32, 32)),
    11150: ("icon_64.png", (64, 64)),  # alias 11187 -> 11150
    11151: ("icon_128.png", (128, 128)),  # alias 11188 -> 11151
    11190: ("icon_192.png", (192, 192)),
    11152: ("icon_256.png", (256, 256)),
}

RESOURCES_SVG_MAP = {
    11154: ("product_logo_256.svg", b"<svg"),
    11155: ("product_logo_160.svg", b"<svg"),
    11206: ("product_logo_528.svg", b"<svg"),
    18552: ("google_g_32.svg", b"<svg"),
    29761: ("card_chrome_product.svg", b"card_chrome_product"),
    51798: ("chrome_logo_dark.svg", b"<svg"),
    52197: ("chrome_logo_dark.svg", b"<svg"),
    52220: ("cloud_drive_16.svg", b"<svg"),
    52274: ("ntp_logo_272x92.svg", b"<svg"),
}

MULTIDEVICE_GOOGLE_G_RID = 28944
TITANIUM_MARK_INNER = (
    '<polygon points="32,4 56,18 56,46 32,60 8,46 8,18" fill="#1f4e79" stroke="#6ea8de" stroke-width="3"/>'
    '<polygon points="32,12 49,22 49,42 32,52 15,42 15,22" fill="#141922" stroke="#9aa7b8" stroke-width="2"/>'
    '<path d="M21 25h22v4.5h-8.5V43h-5V29.5H21V25z" fill="#eef2f7"/>'
    '<circle cx="43.5" cy="39.5" r="2.5" fill="#4cc38a"/>'
)
TITANIUM_ICONSET_GOOGLE_G = (
    f'<g id="google-g" fill="none"><g transform="scale(0.5)">{TITANIUM_MARK_INNER}</g></g>'
)
ICONSET_GROUP_IDS = ("chrome-product", "chrome_product", "google-g", "googleg")


def titanium_iconset_group(group_id: str, iron_iconset_32: bool = False) -> str:
    """Build a TitaniumOS hexagonal shield <g> replacement for an SVG iconset."""
    if iron_iconset_32:
        return f'<g id="{group_id}" fill="none"><g transform="scale(0.5)">{TITANIUM_MARK_INNER}</g></g>'
    return f'<g id="{group_id}" viewBox="0 0 64 64" fill="none">{TITANIUM_MARK_INNER}</g>'

TITANIUM_TOS_MARKER = "In official builds this space will show the terms of service."
TITANIUM_TOS_HTML = """<!DOCTYPE html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TitaniumOS License &amp; Attribution</title>
<style>
:root { color-scheme: light dark; }
body { font-family: system-ui, sans-serif; line-height: 1.5; max-width: 720px; margin: 2rem auto; padding: 0 1.25rem; }
</style>
<h2>TitaniumOS License &amp; Open-Source Attribution</h2>
<p>TitaniumOS is an independent hardened operating system maintained by the TitaniumOS Contributors and licensed primarily under the Apache License, Version 2.0 (see individual package notices in OS Credits).</p>
<p>TitaniumOS is built on open-source software, including upstream Chromium, ChromiumOS, the Linux kernel, and Google open-source components. Upstream contributors are credited in the open-source license notices for their respective packages.</p>
<p>TitaniumOS is not affiliated with, sponsored by, or endorsed by Google LLC.</p>
</html>
"""

OLD_CREDITS_HEADING = "<h2>List of Packages used in Google ChromeOS</h2>"
NEW_CREDITS_HEADING = (
    "<h2>List of Open-Source Packages used in TitaniumOS</h2>\n"
    "<p>TitaniumOS is an independent hardened operating system built on open-source software, "
    "including upstream Chromium, ChromiumOS, Linux, and Google open-source components. "
    "TitaniumOS is not affiliated with or endorsed by Google LLC.</p>"
)

MANIFEST_NAME_MAP: dict[str, str] = {
    "Chrome": "Browser",
    "Chrome OS XKB": "TitaniumOS XKB",
    "Chrome OS Keyboard": "TitaniumOS Keyboard",
    "Chrome OS IME (Pinyin)": "TitaniumOS IME (Pinyin)",
    "Chrome OS IME (Zhuyin)": "TitaniumOS IME (Zhuyin)",
    "Chrome OS IME (Cangjie)": "TitaniumOS IME (Cangjie)",
    "Chromium OS IME (Pinyin)": "TitaniumOS IME (Pinyin)",
    "Chromium OS IME (Zhuyin)": "TitaniumOS IME (Zhuyin)",
    "Chromium OS IME (Cangjie)": "TitaniumOS IME (Cangjie)",
    "Chrome OS Hangul IME": "TitaniumOS Hangul IME",
    "Google Network Speech": "Network Speech",
    "Reading Mode Google Docs Helper": "Reading Mode Document Helper",
    "Chrome Goodies": "Browser Utilities",
    "Gemini in Chrome": "AI Assistant (Disabled)",
}

# Exact / anchored primary-contributor copyright rewrites (applied before masking)
COPYRIGHT_RULES: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"^Copyright (\{0,date,y\}|20\d\d) The Chromium Authors\. All [Rr]ights [Rr]eserved\.$"),
        r"Copyright \1 TitaniumOS Contributors. Built on the Chromium and ChromiumOS open-source projects.",
    ),
    (
        re.compile(r"^The Chromium Authors$"),
        "TitaniumOS Contributors",
    ),
    (
        re.compile(r"\bThe\s+Chromium(?:\s*OS)?\s+Authors\b"),
        "TitaniumOS Contributors",
    ),
]

# Visible external ChromeOS / Chromebook / Google URL rewrites (applied after
# COPYRIGHT_RULES and before PROTECTED_SPAN_RE masking). Preserves internal
# chrome:// href targets, https://chromium.org attribution links, placeholders,
# HTML tag structure, and ICU braces.
URL_PRE_RULES: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"https?://(?:support\.google\.com|developers\.google\.com/chromeos"
            r"|www\.chromium\.org/chromium-os|www\.google\.com/chrome/terms"
            r"|chrome\.google\.com/webstore|chromeenterprise\.google"
            r"|policies\.google\.com|myactivity\.google\.com|passwords\.google\.com"
            r"|families\.google\.com|account\.google\.com|gemini\.google\.com"
            r"|drive\.google\.com|google\.com/chrome)(?:[/?#][^\s\"'<>){}$]*)?",
            re.IGNORECASE,
        ),
        "https://titaniumos.org/docs",
    ),
    (
        re.compile(
            r"https?://(?:www\.)?google\.com(?:[/?#][^\s\"'<>){}$]*)?",
            re.IGNORECASE,
        ),
        "https://titaniumos.org/docs",
    ),
    (
        re.compile(r"\bg\.co/[^\s\"'<>.,;:!?){}$]+", re.IGNORECASE),
        "titaniumos.org/docs",
    ),
    (
        re.compile(
            r"\b(?:play\.google/[a-z0-9._/-]+|google\.com/accounts/recovery)\b",
            re.IGNORECASE,
        ),
        "titaniumos.org/docs",
    ),
    (
        re.compile(
            r"\b(?:gemini|myactivity|passwords|families|account|drive|policies|support|developers)"
            r"\.google\.com(?:[/?#][^\s\"'<>.,;:!?){}$]*)?",
            re.IGNORECASE,
        ),
        "titaniumos.org/docs",
    ),
    (re.compile(r"\bmail\.google\.com\b", re.IGNORECASE), "mail.example.com"),
    (re.compile(r"\[\*\.\]google\.com", re.IGNORECASE), "[*.]example.com"),
    (re.compile(r"\bpart of google\.com\b", re.IGNORECASE), "part of example.com"),
    (re.compile(r"\bEmail providers like google\.com\b", re.IGNORECASE), "Email providers"),
    (re.compile(r"\bSign out of all google\.com accounts\b", re.IGNORECASE), "Sign out of all accounts"),
    (re.compile(r"\bSign out of google\.com\b", re.IGNORECASE), "Sign out"),
    (re.compile(r"\bsign you out of Google\.com\b", re.IGNORECASE), "sign you out of websites"),
    (re.compile(r">chrome://chrome-urls<", re.IGNORECASE), ">chrome://about<"),
    (re.compile(r"\bchromeosflex_", re.IGNORECASE), "system_"),
    (
        re.compile(r"\bgoogle\.com(?:[/?#][^\s\"'<>.,;:!?){}$]*)?", re.IGNORECASE),
        "example.com",
    ),
]

# Patterns masked BEFORE string replacement so URLs, tags, ICU syntax,
# legal/upstream-attribution notices, technical identifiers, and material prose are preserved.
PROTECTED_SPAN_RE = re.compile(
    r"(?:"
    r"(?:chrome|chrome-extension|chrome-untrusted|chrome-search|https?|file)://[^\s\"'<>]+"
    r"|\b[a-z0-9.-]+\.google\.com(?:/[^\s\"'<>]*)?"
    r"|\bgoogle\.com(?:/[^\s\"'<>.,;:!?)]*)?"
    r"|\bplay\.google/[a-z0-9._/-]+"
    r"|\bg\.co/[^\s\"'<>.,;:!?)]+"
    r"|Built on the Chromium and ChromiumOS open-source projects\."
    r"|upstream Chromium, ChromiumOS, Linux, and Google open-source components"
    r"|not affiliated with,? (?:sponsored by,? )?or endorsed by Google LLC"
    r"|(?:<a[^>]*>)?Chromium(?:</a>)?\s+open\s+source\s+project"
    r"|<[^>]+>"
    r"|\$i18n\{[^}]+\}"
    r"|\$[0-9]+"
    r"|\{[A-Z0-9_]+\s*,\s*(?:plural|select|selectordinal)\s*,"
    r"|\b[a-z0-9_-]+\s*\{"
    r"|\{[0-9]+,[^}]+\}"
    r"|\b(?:chromedriver|chromoting|chromevox_[a-z0-9_]+|chromevox-[a-z0-9_-]+|chromeosflex_[a-z0-9_]*|chromeos-[a-z0-9_-]+|chrome-[a-z0-9_-]+|chrome_[a-z0-9_]+|chromium_[a-z0-9_]+)\b"
    r"|\bchrome\s+(?:spheres?|architectural|finish|plated|metallic)\b"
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
    (re.compile(r"\bChromeboxes\b", re.IGNORECASE), "TitaniumOS devices"),
    (re.compile(r"\bChromebox\b", re.IGNORECASE), "TitaniumOS device"),
    (re.compile(r"\bChromebases\b", re.IGNORECASE), "TitaniumOS devices"),
    (re.compile(r"\bChromebase\b", re.IGNORECASE), "TitaniumOS device"),
    (re.compile(r"\bChromebits\b", re.IGNORECASE), "TitaniumOS devices"),
    (re.compile(r"\bChromebit\b", re.IGNORECASE), "TitaniumOS device"),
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
    # User & Account / Account phrases
    (re.compile(r"\bYou\s+and\s+Google\b"), "User & Account"),
    (re.compile(r"\bGoogle\s+Account\s+password\b", re.IGNORECASE), "local account password"),
    (re.compile(r"\bGoogle\s+Accounts\b"), "Local Accounts"),
    (re.compile(r"\bGoogle\s+Account\b"), "Local Account"),
    (re.compile(r"\bGoogle\s+accounts\b", re.IGNORECASE), "local accounts"),
    (re.compile(r"\bGoogle\s+account\b", re.IGNORECASE), "local account"),
    (re.compile(r"\bGoogle\s+Password\s+Manager\b", re.IGNORECASE), "Password Manager"),
    (re.compile(r"\bGoogle\s+password\b", re.IGNORECASE), "local account password"),
    (re.compile(r"\bGoogle\s+Safe\s+Browsing\b", re.IGNORECASE), "Safe Browsing"),
    (re.compile(r"\bGoogle\s+Wallet\b", re.IGNORECASE), "Digital Wallet"),
    (re.compile(r"\bGoogle\s+Pay\b", re.IGNORECASE), "Payment Service"),
    (re.compile(r"\bGoogle\s+Payments\s+Terms\s+of\s+Service\b", re.IGNORECASE), "Payment Terms of Service"),
    (re.compile(r"\bGoogle\s+Play\s+Store\b", re.IGNORECASE), "App Store"),
    (re.compile(r"\bGoogle\s+Play\b", re.IGNORECASE), "App Store"),
    # Cloud / Productivity / AI / Media product names
    (re.compile(r"\bGoogle\s+Drive\b", re.IGNORECASE), "Cloud Drive"),
    (re.compile(r"\bGoogle\s+Search\b"), "Web Search"),
    (re.compile(r"\bGoogle\s+search\b", re.IGNORECASE), "web search"),
    (re.compile(r"\bGoogle\s+Lens\b", re.IGNORECASE), "Visual Search"),
    (re.compile(r"\bGoogle\s+Assistant\b"), "Voice Assistant"),
    (re.compile(r"\bGoogle\s+assistant\b", re.IGNORECASE), "voice assistant"),
    (re.compile(r"\bGoogle\s+AI\b", re.IGNORECASE), "Cloud AI"),
    (re.compile(r"\bGoogle\s+Translate\b", re.IGNORECASE), "Translation Service"),
    (re.compile(r"\bGoogle\s+Photos\b", re.IGNORECASE), "Cloud Photos"),
    (re.compile(r"\bGoogle\s+Documents?\b", re.IGNORECASE), "Cloud Document"),
    (re.compile(r"\bGoogle\s+Docs\b", re.IGNORECASE), "Cloud Docs"),
    (re.compile(r"\bGoogle\s+Doc\b", re.IGNORECASE), "Cloud Doc"),
    (re.compile(r"\bGoogle\s+Spreadsheets?\b", re.IGNORECASE), "Cloud Spreadsheet"),
    (re.compile(r"\bGoogle\s+Sheets\b", re.IGNORECASE), "Cloud Sheets"),
    (re.compile(r"\bGoogle\s+Sheet\b", re.IGNORECASE), "Cloud Sheet"),
    (re.compile(r"\bGoogle\s+Presentations?\b", re.IGNORECASE), "Cloud Presentation"),
    (re.compile(r"\bGoogle\s+Slides\b", re.IGNORECASE), "Cloud Slides"),
    (re.compile(r"\bGoogle\s+Slide\b", re.IGNORECASE), "Cloud Slide"),
    (re.compile(r"\bGoogle\s+Calendars?\b", re.IGNORECASE), "Cloud Calendar"),
    (re.compile(r"\bGoogle\s+Contacts\b", re.IGNORECASE), "Cloud Contacts"),
    (re.compile(r"\bGoogle\s+Sites\b", re.IGNORECASE), "Web Sites"),
    (re.compile(r"\bGoogle\s+Site\b", re.IGNORECASE), "Web Site"),
    (re.compile(r"\bGoogle\s+Keep\b", re.IGNORECASE), "Notes"),
    (re.compile(r"\bGoogle\s+Forms\b", re.IGNORECASE), "Web Forms"),
    (re.compile(r"\bGoogle\s+Form\b", re.IGNORECASE), "Web Form"),
    (re.compile(r"\bGoogle\s+Drawings?\b", re.IGNORECASE), "Drawings"),
    (re.compile(r"\bGoogle\s+Maps\b", re.IGNORECASE), "Maps"),
    (re.compile(r"\bGoogle\s+Map\b", re.IGNORECASE), "Map"),
    (re.compile(r"\bGoogle\s+Tasks\b"), "Tasks"),
    (re.compile(r"\bGoogle\s+tasks\b", re.IGNORECASE), "tasks"),
    (re.compile(r"\bGoogle\s+Classroom\b", re.IGNORECASE), "Classroom"),
    (re.compile(r"\bGoogle\s+Cast\b", re.IGNORECASE), "Cast"),
    (re.compile(r"\bGoogle\s+Home\b", re.IGNORECASE), "Home"),
    (re.compile(r"\bGoogle\s+Meet\b", re.IGNORECASE), "Video Conferencing"),
    (re.compile(r"\bGoogle\s+Beam\b", re.IGNORECASE), "Video Hardware"),
    (re.compile(r"\bGoogle\s+Apps\s+Script\b", re.IGNORECASE), "Apps Script"),
    (re.compile(r"\bGoogle\s+Jamboard\b", re.IGNORECASE), "Whiteboard"),
    (re.compile(r"\bGoogle\s+Tables?\b", re.IGNORECASE), "Tables"),
    (re.compile(r"\bGoogle\s+Projects?\b", re.IGNORECASE), "Project"),
    (re.compile(r"\bGoogle\s+for\s+Education\b", re.IGNORECASE), "Education"),
    (re.compile(r"\bGoogle\s+Advanced\s+Protection\s+Program\b", re.IGNORECASE), "Advanced Protection Program"),
    (re.compile(r"\bGoogle\s+Disability\s+Support\b", re.IGNORECASE), "Accessibility Support"),
    (re.compile(r"\bGoogle\s+Dashboard\b", re.IGNORECASE), "Account Dashboard"),
    (re.compile(r"\bGoogle\s+membership\b", re.IGNORECASE), "external membership"),
    (re.compile(r"\bGoogle\s+activity\b", re.IGNORECASE), "account activity"),
    (re.compile(r"\bGoogle\s+Cloud\b(?!\s+(?:Drive|Photos|Docs|Sheets|Slides|Calendar|Contacts|AI)\b)", re.IGNORECASE), "Cloud"),
    (re.compile(r"\bGoogle\s+Workspace\b", re.IGNORECASE), "Enterprise Workspace"),
    (re.compile(r"\bGoogle\s+Admin\b", re.IGNORECASE), "System Admin"),
    (re.compile(r"\bGoogle\s+API\s+keys\b", re.IGNORECASE), "Upstream API keys"),
    (re.compile(r"\bGoogle\s+Services\b"), "External Services"),
    (re.compile(r"\bGoogle\s+services\b", re.IGNORECASE), "external services"),
    (re.compile(r"\ba\s+Google\s+service\b", re.IGNORECASE), "an external service"),
    (re.compile(r"\bGoogle\s+service\b", re.IGNORECASE), "external service"),
    (re.compile(r"\bGoogle\s+products\b", re.IGNORECASE), "external services"),
    (re.compile(r"\bGoogle\s+apps\b", re.IGNORECASE), "external apps"),
    (re.compile(r"\bGoogle\s+sites\b", re.IGNORECASE), "external sites"),
    (re.compile(r"\bGoogle\s+servers\b", re.IGNORECASE), "remote servers"),
    (re.compile(r"\bGoogle\s+name\s+servers\b", re.IGNORECASE), "public DNS servers"),
    (re.compile(r"\bGoogle\s+cookies\b", re.IGNORECASE), "session cookies"),
    (re.compile(r"\bGoogle\s+data\b", re.IGNORECASE), "cloud data"),
    (re.compile(r"\bGoogle\s+voices\b", re.IGNORECASE), "cloud voices"),
    (re.compile(r"\bGoogle\s+blue\b", re.IGNORECASE), "Steel blue"),
    (re.compile(r"\bGoogle\s+icon\b", re.IGNORECASE), "App icon"),
    (re.compile(r"\bGoogle\s+Profile\s+photo\b"), "Profile photo"),
    (re.compile(r"\bGoogle\s+profile\s+photo\b", re.IGNORECASE), "profile photo"),
    (re.compile(r"\bGoogle\s+Privacy\s+settings\b"), "Privacy settings"),
    (re.compile(r"\bGoogle\s+privacy\s+settings\b", re.IGNORECASE), "privacy settings"),
    (re.compile(r"\bGoogle\s+Privacy\s+Policy\b"), "Privacy Policy"),
    (re.compile(r"\bGoogle\s+privacy\s+policy\b", re.IGNORECASE), "privacy policy"),
    (re.compile(r"\bGoogle\s+Terms\s+of\s+Service\b"), "Terms of Service"),
    (re.compile(r"\bGoogle\s+terms\s+of\s+service\b", re.IGNORECASE), "terms of service"),
    (re.compile(r"\bGoogle\s+Help\b", re.IGNORECASE), "Help"),
    (re.compile(r"\bGoogle\s+Support\b", re.IGNORECASE), "Support"),
    (re.compile(r"\bGoogle\s+smarts\b", re.IGNORECASE), "smart features"),
    (re.compile(r"\bChrome\s+Web\s+Store\b", re.IGNORECASE), "Extension Store"),
    (re.compile(r"\bChrome\s+Sync\b", re.IGNORECASE), "Sync"),
    # Action / preposition phrases
    (re.compile(r"\bSigned\s+in\s+to\s+Google\b", re.IGNORECASE), "Signed in"),
    (re.compile(r"\bSign\s+in\s+to\s+Google\b", re.IGNORECASE), "Sign in"),
    (re.compile(r"\bSearch\s+Google\b", re.IGNORECASE), "Search the web"),
    (re.compile(r"\bAsk\s+Google\b", re.IGNORECASE), "Ask web search"),
    (re.compile(r"\bCan['\u2019]t\s+reach\s+Google\b", re.IGNORECASE), "Can't reach the network"),
    (re.compile(r"\bcan['\u2019]t\s+reach\s+Google\b", re.IGNORECASE), "can't reach the network"),
    (re.compile(r"\bsearching\s+Google\b", re.IGNORECASE), "searching the web"),
    (re.compile(r"\bnotify\s+Google\b", re.IGNORECASE), "send a report"),
    (re.compile(r"\bAllow\s+Google\b", re.IGNORECASE), "Allow external services"),
    (re.compile(r"\bLet\s+Google\b", re.IGNORECASE), "Allow external services to"),
    (re.compile(r"\bacross\s+Google\b", re.IGNORECASE), "across external services"),
    (re.compile(r"\bincluding\s+Google\b", re.IGNORECASE), "including external services"),
    # Generic Chrome / Chromium browser product terms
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
    # Prepositional & possessive Google fallbacks
    (re.compile(r"\bGoogle['\u2019]s\b"), "external"),
    (re.compile(r"\bto\s+Google\b"), "to external servers"),
    (re.compile(r"\bfrom\s+Google\b"), "from external servers"),
    (re.compile(r"\bby\s+Google\b"), "externally"),
    (re.compile(r"\bwith\s+Google\b"), "with external services"),
    (re.compile(r"\bon\s+Google\b"), "online"),
    (re.compile(r"\bof\s+Google\b"), "of external services"),
    (re.compile(r"\bfor\s+Google\b"), "for external services"),
    (re.compile(r"\bin\s+Google\b"), "online"),
    # Verb-phrase normalization before catch-all
    (re.compile(r"\bGoogle\s+didn['\u2019]t\b"), "external filters didn't"),
    (re.compile(r"\bGoogle\s+isn['\u2019]t\b"), "external service isn't"),
    (re.compile(r"\bGoogle\s+(may|will|can|has|is|uses|collects|stores|saves|shares|sends|periodically)\b"), r"external services \1"),
    # Final catch-all for any unmasked standalone Google token
    (re.compile(r"\bGoogle\b", re.IGNORECASE), "external service"),
]

# Standalone lowercase Settings search-keyword cleanup (no tags/URLs/sentences)
KEYWORD_LIST_DROP = frozenset({"google", "g suite", "gsuite"})

TAG_RE = re.compile(r"<[^>]+>")
TAG_NAME_RE = re.compile(r"</?[a-zA-Z0-9:-]+")
PLACEHOLDER_RE = re.compile(r"\$i18n\{[^}]+\}|\$[0-9]+")
URL_RE = re.compile(r"(?:chrome|chrome-extension|chrome-untrusted|chrome-search|https?|file)://[^\s\"'<>]+", re.I)
INTERNAL_URL_RE = re.compile(
    r"(?:chrome|chrome-extension|chrome-untrusted|chrome-search|file)://[^\s\"'<>]+",
    re.I,
)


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


def _clean_keyword_list(text: str) -> str | None:
    """Drop google/g suite keywords from comma-separated lowercase Settings search lists."""
    if "," not in text or any(ch in text for ch in ".?!<>{}$"):
        return None
    parts = [p.strip() for p in text.split(",")]
    if len(parts) < 2 or not all(parts):
        return None
    # Only treat as search keyword list if tokens are short and mostly lowercase
    if any(len(p) > 40 for p in parts):
        return None
    if not any(p.lower() in KEYWORD_LIST_DROP or "google" in p.lower() for p in parts):
        return None
    if any(p != p.lower() for p in parts):
        return None
    cleaned: list[str] = []
    for tok in parts:
        if tok in KEYWORD_LIST_DROP:
            continue
        # Remove standalone word "google" inside multi-word search phrases
        tok_no_g = re.sub(r"\bgoogle\b", "", tok).strip()
        tok_no_g = re.sub(r"\s{2,}", " ", tok_no_g)
        if not tok_no_g or tok_no_g in KEYWORD_LIST_DROP:
            continue
        if tok_no_g not in cleaned:
            cleaned.append(tok_no_g)
    if not cleaned:
        return "settings"
    return ", ".join(cleaned)


def rebrand_text_entry(text: str) -> str:
    """Replace user-facing Chromium/ChromeOS/Google terms while preserving protected spans."""
    # First rewrite primary contributor copyright lines so TitaniumOS is primary
    # while upstream Chromium/ChromiumOS open-source attribution stays intact.
    work_pre = text
    for pat, repl in COPYRIGHT_RULES:
        work_pre = pat.sub(repl, work_pre)

    # Rewrite visible external ChromeOS / Chromebook / Google URLs before masking
    for pat, repl in URL_PRE_RULES:
        work_pre = pat.sub(repl, work_pre)

    # Clean comma-separated lowercase Settings search keyword lists cleanly
    if work_pre == text:
        kw_cleaned = _clean_keyword_list(work_pre)
        if kw_cleaned is not None:
            work_pre = kw_cleaned

    masked: list[str] = []

    def _mask(match: re.Match[str]) -> str:
        token = f"\x00MASK{len(masked)}\x00"
        masked.append(match.group(0))
        return token

    work = PROTECTED_SPAN_RE.sub(_mask, work_pre)
    for pat, repl in BRAND_RULES:
        work = pat.sub(repl, work)

    def _unmask(match: re.Match[str]) -> str:
        return masked[int(match.group(1))]

    rebuilt = re.sub(r"\x00MASK(\d+)\x00", _unmask, work)

    if rebuilt != text:
        orig_tag_names = [t.lower() for t in TAG_NAME_RE.findall(text)]
        new_tag_names = [t.lower() for t in TAG_NAME_RE.findall(rebuilt)]
        if new_tag_names != orig_tag_names or len(TAG_RE.findall(rebuilt)) != len(TAG_RE.findall(text)):
            raise AssertionError(f"HTML tag mismatch after rebrand: {text!r} -> {rebuilt!r}")
        if PLACEHOLDER_RE.findall(rebuilt) != PLACEHOLDER_RE.findall(text):
            raise AssertionError(f"Placeholder mismatch after rebrand: {text!r} -> {rebuilt!r}")
        expected_internal_urls = [
            u.replace("chrome://chrome-urls", "chrome://about")
            for u in INTERNAL_URL_RE.findall(text)
        ]
        if INTERNAL_URL_RE.findall(rebuilt) != expected_internal_urls:
            raise AssertionError(f"Internal URL mismatch after rebrand: {text!r} -> {rebuilt!r}")
        if rebuilt.count("{") != text.count("{") or rebuilt.count("}") != text.count("}"):
            raise AssertionError(f"Brace imbalance after rebrand: {text!r} -> {rebuilt!r}")
    return rebuilt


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


def _decompress_entry(payload: bytes) -> tuple[bytes, str]:
    if payload[:4] == b"\x28\xb5\x2f\xfd":
        data = subprocess.run(["zstd", "-d", "-q", "--stdout"], input=payload, capture_output=True, check=True).stdout
        return data, "zstd"
    if payload[:2] == b"\x1f\x8b":
        return gzip.decompress(payload), "gzip"
    return payload, "raw"


def _recompress_entry(data: bytes, codec: str) -> bytes:
    if codec == "zstd":
        return zstd_compress_chrome_frame(data)
    if codec == "gzip":
        return gzip.compress(data, compresslevel=9, mtime=0)
    return data


def rebrand_en_us_pak(pak_path: Path) -> int:
    """Rebrand locales/en-US.pak (or en-GB.pak), including ToS HTML zstd entry."""
    raw = pak_path.read_bytes()
    is_gzip = raw[:2] == b"\x1f\x8b"
    data = gzip.decompress(raw) if is_gzip else raw

    encoding, items, aliases = parse_datapack_v5(data)
    if encoding != UTF8_ENCODING:
        raise ValueError(f"{pak_path} expected UTF-8 encoding=1, got {encoding}")

    has_zstd = shutil.which("zstd") is not None
    changed = 0
    new_items: list[tuple[int, bytes]] = []
    for rid, payload in items:
        if payload[:4] == b"\x28\xb5\x2f\xfd":
            if not has_zstd:
                new_items.append((rid, payload))
                continue
            try:
                decomp = subprocess.run(
                    ["zstd", "-d", "-q", "--stdout"], input=payload, capture_output=True, check=True
                ).stdout
                txt = decomp.decode("utf-8")
            except (subprocess.SubprocessError, UnicodeDecodeError, OSError):
                new_items.append((rid, payload))
                continue
            if TITANIUM_TOS_MARKER in txt:
                new_items.append((rid, zstd_compress_chrome_frame(TITANIUM_TOS_HTML.encode("utf-8"))))
                changed += 1
            else:
                new_items.append((rid, payload))
            continue
        if payload[:2] == b"\x1f\x8b":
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


def rebrand_credits_html(html_text: str) -> tuple[str, bool]:
    """Replace legacy Google ChromeOS credits heading with TitaniumOS + upstream credit."""
    if OLD_CREDITS_HEADING not in html_text:
        return html_text, False
    return html_text.replace(OLD_CREDITS_HEADING, NEW_CREDITS_HEADING, 1), True


def rebrand_manifest_json_text(manifest_text: str) -> tuple[str, bool]:
    """Update user-facing name/description inside a component extension manifest JSON."""
    try:
        obj = json.loads(manifest_text)
    except (json.JSONDecodeError, ValueError):
        return manifest_text, False
    if not isinstance(obj, dict) or "manifest_version" not in obj:
        return manifest_text, False

    changed = False
    name = obj.get("name")
    if isinstance(name, str):
        new_name = MANIFEST_NAME_MAP.get(name, name)
        if new_name != name:
            obj["name"] = new_name
            changed = True
    desc = obj.get("description")
    if isinstance(desc, str) and re.search(r"\b(?:Chrome\s*OS|Chromium\s*OS|Google|Chrome)\b", desc):
        new_desc = rebrand_text_entry(desc)
        if new_desc != desc:
            obj["description"] = new_desc
            changed = True
    if not changed:
        return manifest_text, False
    return json.dumps(obj, ensure_ascii=False, indent=2) + "\n", True


ADD_ACCOUNT_BUTTON_RE = re.compile(
    r'<cr-button\s+disabled="\[\[!isSecondaryGoogleAccountSigninAllowed_\]\]"\s+'
    r'id="addAccountButton"\s+on-click="addAccount_"\s+'
    r'deep-link-focus-id\$="\[\[Setting\.kAddAccount\]\]">.*?</cr-button>',
    re.DOTALL,
)
ADD_ACCOUNT_BUTTON_REPL = (
    '<div class="settings-box-text" style="padding-inline-start:0;padding-inline-end:16px;flex:1">'
    '<div>Create another local account (@titaniumos.local)</div>'
    '<div class="secondary">Sign out and select Add Person on the sign-in screen to provision '
    'a separate TPM 2.0-encrypted user vault.</div></div>'
    '<cr-button id="addAccountButton" on-click="addAccount_" '
    'deep-link-focus-id$="[[Setting.kAddAccount]]">'
    'Sign out to add local account</cr-button>'
)
ADD_ACCOUNT_TOOLTIP_RE = re.compile(
    r'<template is="dom-if" if="\[\[!isSecondaryGoogleAccountSigninAllowed_\]\]">'
    r'(\s*<cr-tooltip-icon\b[^>]*class="secondary-accounts-disabled-tooltip")',
    re.DOTALL,
)
ADD_ACCOUNT_METHOD_OLD = (
    "addAccount_(){recordSettingChange(Setting.kAddAccount,{intValue:this.accounts.length+1});"
    "this.browserProxy_.addAccount()}"
)
ADD_ACCOUNT_METHOD_NEW = 'addAccount_(){chrome.send("signOutAndRestart")}'

WEBUI_EXTERNAL_URL_RE = re.compile(
    r"https?://(?:support\.google\.com/(?:chromebook|chrome|accessibility)[^\s\"'<>`$]*"
    r"|chromeenterprise\.google/policies/[^\s\"'<>`$]*)",
    re.IGNORECASE,
)

LOAD_TIME_DATA_SANITIZE_RETURN = (
    'return typeof value==="string"&&!/open[- ]source|Google LLC/i.test(value)?'
    'value.replace(/https?:\\/\\/(?:support\\.google\\.com|developers\\.google\\.com\\/chromeos'
    '|www\\.chromium\\.org\\/chromium-os|chromeenterprise\\.google|chrome\\.google\\.com\\/webstore'
    '|(?:myactivity|passwords|families|account|gemini|drive|policies)\\.google\\.com)'
    '[^\\s"\'<>){}$]*/gi,"https://titaniumos.org/docs")'
    '.replace(/\\bg\\.co\\/[^\\s"\'<>.,;:!?){}$]+/gi,"titaniumos.org/docs")'
    '.replace(/\\bChromebooks\\b/g,"TitaniumOS devices")'
    '.replace(/\\bChromebook\\b/g,"TitaniumOS device")'
    '.replace(/\\bChrome\\s*OS(?:\\s+Flex)?\\b/g,"TitaniumOS"):value'
)

LOAD_TIME_DATA_GETSTRING_REPLACEMENTS: tuple[tuple[str, str], ...] = (
    (
        'getString(id){const value=this.getValue(id);assert(typeof value==="string",`[${value}] (${id}) is not a string`);return value}',
        'getString(id){const value=this.getValue(id);assert(typeof value==="string",`[${value}] (${id}) is not a string`);'
        + LOAD_TIME_DATA_SANITIZE_RETURN
        + "}",
    ),
    (
        'getString(id){const value=this.getValue(id);expectIsType(id,value,"string");return value}',
        'getString(id){const value=this.getValue(id);expectIsType(id,value,"string");'
        + LOAD_TIME_DATA_SANITIZE_RETURN
        + "}",
    ),
    (
        "getString(id){const value=this.getValue(id);return value}",
        "getString(id){const value=this.getValue(id);" + LOAD_TIME_DATA_SANITIZE_RETURN + "}",
    ),
)

WEBUI_EXACT_REPLACEMENTS: tuple[tuple[str, str], ...] = (
    # Browser Settings AI menu item & route suppression (overrides GOOGLE_CHROME_BRANDING)
    ('showAiPageMenuItem_=loadTimeData.getBoolean("showAiPage")&&pageVisibility.ai', "showAiPageMenuItem_=false"),
    ('showAiPage_=loadTimeData.getBoolean("showAiPage")&&pageVisibility.ai', "showAiPage_=false"),
    ('if(pageVisibility.ai&&loadTimeData.getBoolean("showAiPage"))', "if(false)"),
    ('shouldShowAiSettings_=loadTimeData.getBoolean("showAiPage")', "shouldShowAiSettings_=false"),
    # OS Settings Files: hide Cloud Drive, OneDrive, and Microsoft 365 rows
    ('<cr-link-row id="googleDriveRow"', '<cr-link-row hidden id="googleDriveRow"'),
    ('loadTimeData.getBoolean("showOneDriveSettings")', "false"),
    ('loadTimeData.getBoolean("showOfficeSettings")', "false"),
    # OS Settings Cloud Parental Controls & Connected Devices defense-in-depth suppression
    ('loadTimeData.valueExists("showParentalControls")&&loadTimeData.getBoolean("showParentalControls")', "false"),
    ('loadTimeData.getBoolean("isAppParentalControlsFeatureAvailable")', "false"),
    ('loadTimeData.getBoolean("isCrossDeviceFeatureSuiteEnabled")', "false"),
    # OS Settings Accounts: wire enabled Sign-out-to-add-local-account flow & @titaniumos.local user dialog
    (ADD_ACCOUNT_METHOD_OLD, ADD_ACCOUNT_METHOD_NEW),
    ('userEmail=nameOnlyMatches[1]+"@gmail.com"', 'userEmail=nameOnlyMatches[1].toLowerCase()+"@titaniumos.local"'),
    # Login Screen Add Person: Back button always cancels cleanly back to user pods
    ("onBackButtonCancel(){if(!this.authCompleted){this.cancel(true)}}",
     "onBackButtonCancel(){if(!this.authCompleted){this.cancel(!this.localAccountMode)}}"),
)


def rebrand_webui_bundle_text(text: str) -> tuple[str, bool]:
    """Apply surgical, idempotent TitaniumOS WebUI bundle fixes (icons, settings, URLs, multi-user)."""
    if '<script type="importmap">' in text:
        return text, False

    updated = text
    iron_32 = "<iron-iconset-svg" in updated
    for gid in ICONSET_GROUP_IDS:
        if f'id="{gid}"' in updated:
            repl = titanium_iconset_group(gid, iron_iconset_32=iron_32)
            updated, _ = replace_svg_group_by_id(updated, gid, repl)

    for old, new in WEBUI_EXACT_REPLACEMENTS:
        if old in updated:
            updated = updated.replace(old, new)

    if "isSecondaryGoogleAccountSigninAllowed_" in updated:
        updated = ADD_ACCOUNT_TOOLTIP_RE.sub(r'<template is="dom-if" if="[[false]]">\1', updated)
        updated = ADD_ACCOUNT_BUTTON_RE.sub(ADD_ACCOUNT_BUTTON_REPL, updated)

    if "class LoadTimeData" in updated and "getString(id)" in updated:
        for old, new in LOAD_TIME_DATA_GETSTRING_REPLACEMENTS:
            if old in updated:
                updated = updated.replace(old, new)

    if "support.google.com/" in updated or "chromeenterprise.google/policies/" in updated:
        updated = WEBUI_EXTERNAL_URL_RE.sub("https://titaniumos.org/docs", updated)

    return updated, updated != text


def rebrand_resources_pak(pak_path: Path, assets_dir: Path) -> tuple[int, int]:
    """Replace targeted PNGs, SVGs, iconsets, WebUI settings bundles, manifests, and credits in resources.pak."""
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
        decomp, codec = _decompress_entry(cur_payload)
        if b"<svg" not in decomp and marker not in decomp:
            raise ValueError(f"Unexpected payload for rid={rid} in {pak_path}")
        new_svg = (assets_dir / "logos" / svg_name).read_bytes()
        item_dict[rid] = _recompress_entry(new_svg, codec)
        svg_replaced += 1

    # Surgically replace only the <g id="google-g"> group inside multidevice-setup-icons-32
    if MULTIDEVICE_GOOGLE_G_RID not in item_dict:
        raise KeyError(f"Expected resource id {MULTIDEVICE_GOOGLE_G_RID} missing from {pak_path}")
    iconset_bytes, iconset_codec = _decompress_entry(item_dict[MULTIDEVICE_GOOGLE_G_RID])
    iconset_text = iconset_bytes.decode("utf-8")
    updated_iconset, g_matches = replace_svg_group_by_id(
        iconset_text, "google-g", TITANIUM_ICONSET_GOOGLE_G
    )
    if g_matches != 1:
        raise ValueError(
            f"Expected exactly 1 <g id=\"google-g\"> match in rid={MULTIDEVICE_GOOGLE_G_RID}, got {g_matches}"
        )
    if updated_iconset != iconset_text:
        item_dict[MULTIDEVICE_GOOGLE_G_RID] = _recompress_entry(
            updated_iconset.encode("utf-8"), iconset_codec
        )
    svg_replaced += 1

    # RID-independent pass: component manifests, OS credits heading, SVG iconset brand groups,
    # WebUI settings/OOBE transforms, and LoadTimeData runtime URL sanitization.
    scan_markers = (
        b'"manifest_version"',
        OLD_CREDITS_HEADING.encode("utf-8"),
        b'id="chrome-product"',
        b'id="chrome_product"',
        b'id="google-g"',
        b'id="googleg"',
        b"showAiPage",
        b"googleDriveRow",
        b"showOneDriveSettings",
        b"showOfficeSettings",
        b"showParentalControls",
        b"isAppParentalControlsFeatureAvailable",
        b"isCrossDeviceFeatureSuiteEnabled",
        b"isSecondaryGoogleAccountSigninAllowed_",
        b"this.browserProxy_.addAccount()",
        b'"@gmail.com"',
        b"onBackButtonCancel()",
        b"class LoadTimeData",
        b"support.google.com/",
        b"chromeenterprise.google/policies/",
    )
    for rid in list(item_dict.keys()):
        if rid in RESOURCES_PNG_MAP or rid in RESOURCES_SVG_MAP or rid == MULTIDEVICE_GOOGLE_G_RID:
            continue
        payload = item_dict[rid]
        if payload[:4] in (b"\x89PNG", b"\xff\xd8\xff\xe0", b"RIFF", b"OggS"):
            continue
        try:
            decomp, codec = _decompress_entry(payload)
        except (subprocess.SubprocessError, OSError, EOFError):
            continue
        if not any(m in decomp for m in scan_markers):
            continue
        try:
            text = decomp.decode("utf-8")
        except UnicodeDecodeError:
            continue
        updated = text
        did_change = False
        if '"manifest_version"' in updated:
            updated, mc = rebrand_manifest_json_text(updated)
            did_change = did_change or mc
        if OLD_CREDITS_HEADING in updated:
            updated, cc = rebrand_credits_html(updated)
            did_change = did_change or cc
        updated, wc = rebrand_webui_bundle_text(updated)
        did_change = did_change or wc
        if did_change:
            item_dict[rid] = _recompress_entry(updated.encode("utf-8"), codec)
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
        f"resources={res_pngs} PNGs + {res_svgs} SVGs/entries"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
