"""The 4-word fingerprint shown on the device and on the approval page.

Algorithm (the firmware must match it exactly):
  blob   = the SSH public key in wire format (the base64 field of the
           OpenSSH line, decoded)
  digest = SHA-256(blob)
  take the first 44 bits of digest, big-endian, as four 11-bit numbers
  each number indexes the BIP-39 English word list (2048 words)
  words are joined with single spaces, lower case

44 bits is enough for a person comparing two short phrases: an attacker
would need ~2^43 key pairs to match a given phrase by chance.
"""
from __future__ import annotations

import base64
import hashlib
from functools import lru_cache

from mnemonic import Mnemonic


@lru_cache(maxsize=1)
def wordlist() -> list[str]:
    words = Mnemonic("english").wordlist
    assert len(words) == 2048
    return list(words)


def key_blob(openssh_public_key: str) -> bytes:
    parts = openssh_public_key.strip().split()
    if len(parts) < 2:
        raise ValueError("not an OpenSSH public key line")
    return base64.b64decode(parts[1], validate=True)


def fingerprint_words(openssh_public_key: str) -> str:
    digest = hashlib.sha256(key_blob(openssh_public_key)).digest()
    bits = int.from_bytes(digest[:6], "big") >> 4  # first 44 bits
    words = wordlist()
    out = []
    for shift in (33, 22, 11, 0):
        out.append(words[(bits >> shift) & 0x7FF])
    return " ".join(out)


def normalise_words(text: str) -> str:
    return " ".join(text.lower().split())
