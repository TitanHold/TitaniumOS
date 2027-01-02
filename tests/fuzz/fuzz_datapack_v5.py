#!/usr/bin/env python3
"""Property-based & mutation fuzzer for DataPack v5 parser/serializer."""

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


def exercise_raw_bytes(buf: bytes) -> None:
    try:
        enc, items, aliases = MOD.parse_datapack_v5(buf)
    except ValueError:
        return
    # Any valid parse must round-trip unless resource IDs collide in fuzz header
    ids = [rid for rid, _ in items]
    if len(ids) == len(set(ids)):
        repacked = MOD.build_datapack_v5(enc, items, aliases)
        enc2, items2, aliases2 = MOD.parse_datapack_v5(repacked)
        assert enc2 == enc
        assert len(items2) == len(items)
        assert len(aliases2) == len(aliases)


def exercise_structured(items: list[tuple[int, bytes]], alias_pairs: list[tuple[int, int]]) -> None:
    # Deduplicate IDs cleanly while preserving random order
    seen: set[int] = set()
    uniq_items: list[tuple[int, bytes]] = []
    for rid, payload in items:
        if rid not in seen:
            seen.add(rid)
            uniq_items.append((rid, payload))
    if not uniq_items:
        return
    valid_rids = [rid for rid, _ in uniq_items]
    uniq_aliases = [(aid & 0xFFFF, valid_rids[idx % len(valid_rids)]) for aid, idx in alias_pairs]
    packed = MOD.build_datapack_v5(MOD.UTF8_ENCODING, uniq_items, uniq_aliases)
    enc, out_items, out_aliases = MOD.parse_datapack_v5(packed)
    assert enc == MOD.UTF8_ENCODING
    assert out_items == sorted(uniq_items, key=lambda pair: pair[0])
    assert out_aliases == sorted(uniq_aliases, key=lambda pair: pair[0])


def main() -> int:
    max_examples = int(os.environ.get("HYPOTHESIS_MAX_EXAMPLES", "300"))
    try:
        from hypothesis import given, settings
        from hypothesis import strategies as st

        @given(st.binary(min_size=0, max_size=512))
        @settings(max_examples=max_examples, deadline=None)
        def prop_raw(data: bytes) -> None:
            exercise_raw_bytes(data)

        @given(
            st.lists(
                st.tuples(st.integers(0, 65535), st.binary(min_size=0, max_size=128)),
                min_size=1,
                max_size=16,
            ),
            st.lists(st.tuples(st.integers(0, 65535), st.integers(0, 64)), max_size=8),
        )
        @settings(max_examples=max_examples, deadline=None)
        def prop_roundtrip(items, aliases) -> None:
            exercise_structured(items, aliases)

        prop_raw()
        prop_roundtrip()
        print(f"FUZZ_OK target=fuzz_datapack_v5 mode=hypothesis max_examples={max_examples}")
        return 0
    except ImportError:
        rng = random.Random(20261207)
        seed = MOD.build_datapack_v5(1, [(10, b"hello"), (20, b"world")], [(99, 10)])
        for _ in range(max_examples * 5):
            # Mutate seed or generate random bytes
            if rng.random() < 0.7:
                b = bytearray(seed)
                for _ in range(rng.randint(1, 5)):
                    if not b:
                        break
                    b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
                exercise_raw_bytes(bytes(b))
            else:
                exercise_raw_bytes(rng.randbytes(rng.randint(0, 128)))
            n_items = rng.randint(1, 10)
            rand_items = [(rng.randint(0, 65535), rng.randbytes(rng.randint(0, 64))) for _ in range(n_items)]
            rand_aliases = [(rng.randint(0, 65535), rng.randint(0, 32)) for _ in range(rng.randint(0, 6))]
            exercise_structured(rand_items, rand_aliases)
        print(f"FUZZ_OK target=fuzz_datapack_v5 mode=prng iterations={max_examples * 5}")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
