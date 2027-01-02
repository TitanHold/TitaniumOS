#!/usr/bin/env python3
"""Property-based & mutation fuzzer for TitaniumOS string rebranding invariants."""

from __future__ import annotations

import importlib.util
import os
import random
import sys
import types
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
REBRAND_PATH = (
    REPO_ROOT
    / "overlay-amd64-titanium/chromeos-base/titaniumos-branding/files/rebrand_chrome_paks.py"
)

if "PIL" not in sys.modules:
    try:
        import PIL  # noqa: F401
    except ImportError:
        pil_mod = types.ModuleType("PIL")
        pil_mod.Image = types.SimpleNamespace(open=None)
        sys.modules["PIL"] = pil_mod

spec = importlib.util.spec_from_file_location("rebrand_chrome_paks", str(REBRAND_PATH))
MOD = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(MOD)

TOKENS = [
    "Google", "Chrome", "Chromium", "ChromeOS Flex", "Chromebook",
    "Google Account", "Google Drive", "Google Wallet", "Google LLC",
    "The Chromium Authors", "Chromium open source project",
    '<a href="https://chromium.org">', "</a>", "<b>", "</b>",
    "$1", "$2", "$i18n{brandLink}",
    "https://google.com/chrome", "chrome://settings", "support.google.com/chrome",
    "{COUNT, plural, =1 {one Google tab} other {# Chrome tabs}}",
    "by Google", "to Google", "Google's", "chrome spheres", " ", "\n",
]


def check_invariants(text: str) -> None:
    out1 = MOD.rebrand_text_entry(text)
    out2 = MOD.rebrand_text_entry(out1)
    assert out1 == out2, f"Not idempotent:\n  in={text!r}\n  out1={out1!r}\n  out2={out2!r}"
    assert [t.lower() for t in MOD.TAG_NAME_RE.findall(out1)] == [t.lower() for t in MOD.TAG_NAME_RE.findall(text)]
    assert len(MOD.TAG_RE.findall(out1)) == len(MOD.TAG_RE.findall(text))
    assert MOD.PLACEHOLDER_RE.findall(out1) == MOD.PLACEHOLDER_RE.findall(text)
    expected_internal = [
        u.replace("chrome://chrome-urls", "chrome://about")
        for u in MOD.INTERNAL_URL_RE.findall(text)
    ]
    assert MOD.INTERNAL_URL_RE.findall(out1) == expected_internal
    assert out1.count("{") == text.count("{")
    assert out1.count("}") == text.count("}")


def main() -> int:
    max_examples = int(os.environ.get("HYPOTHESIS_MAX_EXAMPLES", "300"))
    try:
        from hypothesis import given, settings
        from hypothesis import strategies as st

        token_list = st.lists(
            st.sampled_from(TOKENS) | st.text(alphabet=st.characters(blacklist_categories=("Cs", "Cc")), max_size=12),
            min_size=1,
            max_size=14,
        )

        @given(token_list)
        @settings(max_examples=max_examples, deadline=None)
        def prop_rebrand(parts: list[str]) -> None:
            check_invariants(" ".join(parts))

        prop_rebrand()
        print(f"FUZZ_OK target=fuzz_rebrand_text mode=hypothesis max_examples={max_examples}")
        return 0
    except ImportError:
        rng = random.Random(20261208)
        for _ in range(max_examples * 5):
            parts = [rng.choice(TOKENS) for _ in range(rng.randint(1, 14))]
            check_invariants(" ".join(parts))
        print(f"FUZZ_OK target=fuzz_rebrand_text mode=prng iterations={max_examples * 5}")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
