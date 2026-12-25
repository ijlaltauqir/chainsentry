"""Merkle tree matching EvidenceRegistry.verifyAlert.

Leaves are hashed with a 0x00 prefix and inner nodes with 0x01, so an inner node cannot be
presented as an alert. Pairs are sorted, so a proof needs no left or right markers. A node
without a partner moves up unchanged. It is never paired with itself, because that would let
two different alert lists share one root (the flaw behind CVE-2012-2459 in Bitcoin).
"""

from __future__ import annotations

from collections.abc import Sequence

from eth_utils import keccak


def _leaf(item: bytes) -> bytes:
    return keccak(b"\x00" + item)


def _node(a: bytes, b: bytes) -> bytes:
    return keccak(b"\x01" + min(a, b) + max(a, b))


def _next_level(level: list[bytes]) -> list[bytes]:
    paired = [_node(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
    return paired + level[-1:] if len(level) % 2 else paired


def merkle_root(items: Sequence[bytes]) -> bytes:
    if not items:
        raise ValueError("A Merkle tree needs at least one item")
    level = [_leaf(item) for item in items]
    while len(level) > 1:
        level = _next_level(level)
    return level[0]


def merkle_proof(items: Sequence[bytes], index: int) -> list[bytes]:
    if not 0 <= index < len(items):
        raise IndexError("No such item in the tree")
    level = [_leaf(item) for item in items]
    proof = []
    while len(level) > 1:
        sibling = index ^ 1
        if sibling < len(level):
            proof.append(level[sibling])
        level = _next_level(level)
        index //= 2
    return proof


def verify_proof(item: bytes, proof: Sequence[bytes], root: bytes) -> bool:
    node = _leaf(item)
    for sibling in proof:
        node = _node(node, sibling)
    return node == root
