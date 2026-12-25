import hashlib
from pathlib import Path

import pytest

from chainsentry.chain import ChainError, Registry, _artifact, _send, local_chain

ROOT, MODEL = b"\1" * 32, b"\2" * 32


def as_account(registry, index):
    other = Registry(registry.w3, registry.address)
    other.sender = registry.w3.eth.accounts[index]
    return other


def test_anchor_stores_what_it_was_given(registry):
    batch_id, tx_hash = registry.anchor(ROOT, MODEL, 5)
    batch = registry.batch(batch_id)
    assert (batch.id, batch.root, batch.model_hash, batch.alert_count) == (0, ROOT, MODEL, 5)
    assert batch.sensor == registry.sender
    assert batch.anchored_at == registry.w3.eth.get_block("latest")["timestamp"]
    assert len(tx_hash) == 66
    assert registry.find(ROOT) == 0
    assert registry.find(MODEL) is None


@pytest.mark.parametrize(
    ("root", "count", "error"),
    [(b"\0" * 32, 1, "EmptyBatch"), (ROOT, 0, "EmptyBatch")],
)
def test_empty_batches_are_refused(registry, root, count, error):
    with pytest.raises(ChainError, match=error):
        registry.anchor(root, MODEL, count)


def test_a_root_can_be_anchored_once(registry):
    registry.anchor(ROOT, MODEL, 1)
    with pytest.raises(ChainError, match="RootAlreadyAnchored"):
        registry.anchor(ROOT, MODEL, 1)
    assert len(registry.batches()) == 1


def test_only_allowed_sensors_can_anchor(registry):
    outsider = as_account(registry, 1)
    with pytest.raises(ChainError, match="NotSensor"):
        outsider.anchor(ROOT, MODEL, 1)

    registry.set_sensor(outsider.sender, True)
    outsider.anchor(ROOT, MODEL, 1)

    registry.set_sensor(outsider.sender, False)
    with pytest.raises(ChainError, match="NotSensor"):
        outsider.anchor(MODEL, MODEL, 1)
    assert registry.batch(0).sensor == outsider.sender  # old evidence survives


def test_only_the_owner_manages_sensors(registry):
    outsider = as_account(registry, 1)
    with pytest.raises(ChainError, match="NotOwner"):
        outsider.set_sensor(outsider.sender, True)


def test_ownership_needs_acceptance(registry):
    new, thief = as_account(registry, 1), as_account(registry, 2)
    functions = registry.contract.functions
    with pytest.raises(ChainError, match="NotOwner"):
        _send(registry.w3, functions.transferOwnership(thief.sender), thief.sender)
    _send(registry.w3, functions.transferOwnership(new.sender), registry.sender)
    assert functions.owner().call() == registry.sender
    with pytest.raises(ChainError, match="NotPendingOwner"):
        _send(registry.w3, functions.acceptOwnership(), thief.sender)
    _send(registry.w3, functions.acceptOwnership(), new.sender)
    assert functions.owner().call() == new.sender


def test_unknown_batch(registry):
    with pytest.raises(ChainError, match="UnknownBatch"):
        registry.batch(0)
    with pytest.raises(ChainError, match="UnknownBatch"):
        registry.verify_alert(0, ROOT, [])


def test_nothing_in_the_contract_can_rewrite_a_batch():
    writers = {
        f["name"]
        for f in _artifact()["abi"]
        if f["type"] == "function" and f["stateMutability"] not in ("view", "pure")
    }
    assert writers == {"anchor", "setSensor", "transferOwnership", "acceptOwnership"}


def test_shipped_bytecode_belongs_to_this_source():
    source = Path(__file__).parents[1] / "contracts" / "EvidenceRegistry.sol"
    text = source.read_text("utf-8")
    assert _artifact()["sourceSha256"] == hashlib.sha256(text.encode()).hexdigest()


def test_signing_with_a_private_key():
    w3 = local_chain()
    account = w3.eth.account.create()
    funds = {"from": w3.eth.accounts[0], "to": account.address, "value": 10**18}
    w3.eth.wait_for_transaction_receipt(w3.eth.send_transaction(funds))
    registry = Registry.deploy(w3, account.key.hex())
    registry.anchor(ROOT, MODEL, 1)
    assert registry.batch(0).sensor == account.address


def test_bad_private_key_is_not_repeated_in_the_error():
    with pytest.raises(ChainError) as caught:
        Registry.deploy(local_chain(), "0xnot-a-key")
    assert "not-a-key" not in str(caught.value)
    assert caught.value.__suppress_context__


def test_address_without_contract(registry):
    with pytest.raises(ChainError, match="no contract"):
        Registry(registry.w3, "0x" + "11" * 20)
    with pytest.raises(ChainError, match="Not a contract address"):
        Registry(registry.w3, "hello")
