import pytest
from hypothesis import given
from hypothesis import strategies as st

from chainsentry.merkle import _leaf, _node, merkle_proof, merkle_root, verify_proof

items = st.lists(st.binary(min_size=32, max_size=32), min_size=1, max_size=40, unique=True)


@given(items)
def test_every_item_has_a_valid_proof(values):
    root = merkle_root(values)
    assert all(verify_proof(v, merkle_proof(values, i), root) for i, v in enumerate(values))


@given(items, st.data())
def test_any_change_breaks_the_root(values, data):
    index = data.draw(st.integers(0, len(values) - 1))
    byte, bit = data.draw(st.integers(0, 31)), data.draw(st.integers(0, 7))
    changed = bytearray(values[index])
    changed[byte] ^= 1 << bit
    altered = [*values[:index], bytes(changed), *values[index + 1 :]]
    assert merkle_root(altered) != merkle_root(values)
    assert not verify_proof(bytes(changed), merkle_proof(values, index), merkle_root(values))


@given(items)
def test_repeating_the_last_item_changes_the_root(values):
    # Bitcoin's tree gives [a, b, c] and [a, b, c, c] the same root (CVE-2012-2459).
    assert merkle_root([*values, values[-1]]) != merkle_root(values)


def test_inner_node_cannot_pose_as_an_item():
    a, b, c, d = (bytes([i]) * 32 for i in range(4))
    root = merkle_root([a, b, c, d])
    left, right = _node(_leaf(a), _leaf(b)), _node(_leaf(c), _leaf(d))
    assert _node(left, right) == root
    assert not verify_proof(left, [right], root)


def test_contract_agrees_with_python(registry):
    for size in (1, 2, 3, 5, 8, 11):
        values = [bytes([size, i]) * 16 for i in range(size)]
        batch, _ = registry.anchor(merkle_root(values), b"\1" * 32, size)
        for i, value in enumerate(values):
            proof = merkle_proof(values, i)
            assert registry.verify_alert(batch, value, proof)
            assert not registry.verify_alert(batch, b"\xff" * 32, proof)


def test_bad_input():
    with pytest.raises(ValueError, match="at least one"):
        merkle_root([])
    with pytest.raises(IndexError):
        merkle_proof([b"a"], 1)
