#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Build the backdoored E1 Pro pak from the stock pak (no upload).

  uv run build_pwn_pak.py <stock.pak> <out.pak>
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "1-unsigned-firmware"))
import pak  # noqa: E402

pak.build_pwn(sys.argv[1], sys.argv[2])
