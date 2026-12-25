"""What an intruder with full access to the database could try, and what `verify` says."""

import json

import pytest

from chainsentry.chain import ChainError, Registry
from chainsentry.demo import tamper
from chainsentry.evidence import alert_hash
from chainsentry.merkle import merkle_root
from chainsentry.service import EvidenceError, Sentry, check_proof
from chainsentry.store import Store


def kinds(sentry):
    return [f.kind for f in sentry.verify().findings]


def sql(sentry, statement, *args):
    sentry.store._db.execute(statement, args)


def first(sentry, local_batch=1):
    return sentry.store.alerts_in(local_batch)[0]


def test_untouched_evidence_is_intact(sentry):
    result = sentry.verify()
    assert result.intact
    assert result.batches_checked == 2
    assert result.alerts_checked == sentry.store.alert_count() > 5
    assert result.pending == 0


def test_edited_alert_is_named(sentry):
    changed = tamper(sentry.store)
    (finding,) = sentry.verify().findings
    assert (finding.kind, finding.alert_id) == ("alert_modified", changed)


def test_one_added_space_is_enough(sentry):
    sql(sentry, "UPDATE alerts SET body = body || ' ' WHERE id = ?", first(sentry).id)
    assert kinds(sentry) == ["alert_modified"]


def test_deleted_alert(sentry):
    sql(sentry, "DELETE FROM alerts WHERE id = ?", first(sentry).id)
    assert kinds(sentry) == ["alert_deleted"]


def test_all_alerts_of_a_batch_deleted(sentry):
    sql(sentry, "DELETE FROM alerts WHERE batch_id = 1")
    assert kinds(sentry) == ["alert_deleted"]


def test_alert_slipped_into_an_old_batch(sentry):
    body = first(sentry).body.replace("al_", "al_f")
    sql(
        sentry,
        "INSERT INTO alerts (id, body, hash, batch_id, position) VALUES ('new', ?, ?, 1, 99)",
        body,
        alert_hash(body).hex(),
    )
    assert kinds(sentry) == ["alert_added"]


def test_alert_swapped_for_another_with_a_fresh_hash(sentry):
    alert = first(sentry)
    body = alert.body.replace(alert.data["source_ip"], "198.51.100.7")
    new_hash = alert_hash(body).hex()
    sql(sentry, "UPDATE alerts SET body = ?, hash = ? WHERE id = ?", body, new_hash, alert.id)
    assert kinds(sentry) == ["batch_rewritten"]

    # Rewriting the stored root as well makes the database consistent, but not the chain.
    hashes = [bytes.fromhex(a.hash) for a in sentry.store.alerts_in(1)]
    sql(sentry, "UPDATE batches SET root = ? WHERE id = 1", merkle_root(hashes).hex())
    assert kinds(sentry) == ["batch_rewritten"]


def test_whole_batch_deleted(sentry):
    sql(sentry, "DELETE FROM alerts WHERE batch_id = 2")
    sql(sentry, "DELETE FROM batches WHERE id = 2")
    assert kinds(sentry) == ["batch_missing"]


def test_database_replaced_with_an_empty_one(sentry):
    empty = Store(":memory:")
    assert kinds(Sentry(empty, registry=sentry.registry)) == ["batch_missing", "batch_missing"]
    empty.close()


def test_invented_batch(sentry):
    sql(
        sentry,
        "INSERT INTO batches (chain_batch_id, root, model_sha256, alert_count) "
        "VALUES (9, 'a', 'b', 1)",
    )
    assert kinds(sentry) == ["batch_forged"]


def test_batch_blamed_on_another_model(sentry):
    sql(sentry, "UPDATE batches SET model_sha256 = ? WHERE id = 1", "ab" * 32)
    assert kinds(sentry) == ["model_changed"]


def test_alert_edited_before_anchoring(sentry, log_lines):
    sentry.ingest(log_lines)
    waiting = sentry.store.unanchored()[0]
    sql(sentry, "UPDATE alerts SET body = body || ' ' WHERE id = ?", waiting.id)
    with pytest.raises(EvidenceError, match="changed before it was anchored"):
        sentry.anchor()


def test_waiting_alerts_are_reported_as_unprotected(sentry, log_lines):
    found = len(sentry.ingest(log_lines).alerts)
    result = sentry.verify()
    assert result.intact
    assert result.pending == found


def test_another_sensor_on_the_same_contract_is_ignored(sentry):
    other = Registry(sentry.registry.w3, sentry.registry.address)
    other.sender = other.w3.eth.accounts[1]
    sentry.registry.set_sensor(other.sender, True)
    other.anchor(b"\7" * 32, b"\7" * 32, 1)
    assert sentry.verify().intact


# --- crashes ---


def test_crash_after_the_chain_accepted_a_batch(sentry, log_lines, monkeypatch):
    sentry.ingest(log_lines)
    real = sentry.registry.anchor

    def crash(*args):
        real(*args)
        raise ChainError("connection lost")

    monkeypatch.setattr(sentry.registry, "anchor", crash)
    with pytest.raises(ChainError):
        sentry.anchor()
    assert sentry.verify().pending > 0

    monkeypatch.setattr(sentry.registry, "anchor", real)
    (batch,) = sentry.anchor()  # finds the batch on chain, does not send it twice
    assert batch.chain_batch_id == 2
    assert len(sentry.registry.batches()) == 3
    assert sentry.verify().intact


def test_crash_before_the_chain_saw_a_batch(sentry, log_lines, monkeypatch):
    sentry.ingest(log_lines)

    def down(*_):
        raise ChainError("down")

    with monkeypatch.context() as patch:
        patch.setattr(sentry.registry, "anchor", down)
        with pytest.raises(ChainError):
            sentry.anchor()
    assert [b.chain_batch_id for b in sentry.anchor()] == [2]
    assert sentry.verify().intact
    assert sentry.anchor() == []


# --- proofs ---


def test_every_alert_can_be_proved(sentry):
    for alert in sentry.store.recent_alerts():
        bundle = json.loads(json.dumps(sentry.prove(alert.id)))
        assert check_proof(bundle, sentry.registry).sensor == sentry.registry.sender


def test_proof_reveals_only_its_own_alert(sentry):
    alerts = sentry.store.alerts_in(1)
    text = json.dumps(sentry.prove(alerts[0].id))
    assert alerts[0].id in text
    assert not any(a.id in text for a in alerts[1:])


@pytest.mark.parametrize(
    "change",
    [
        lambda b: {**b, "alert": b["alert"].replace('"request_count":', '"request_count":9')},
        lambda b: {**b, "proof": [*b["proof"][::-1], "0x" + "00" * 32]},
        lambda b: {**b, "batch_id": 1},
        lambda b: {**b, "contract": "0x" + "11" * 20},
        lambda b: {**b, "chain_id": 1},
        lambda b: {**b, "format": "other"},
        lambda b: {**b, "batch_id": -1},
        lambda b: {**b, "proof": ["0x00"]},
        lambda b: {**b, "proof": None},
        lambda b: {**b, "proof": [1]},
        lambda b: {"format": b["format"]},
        lambda b: [],
        lambda b: None,
    ],
)
def test_altered_proofs_are_rejected(sentry, change):
    bundle = sentry.prove(first(sentry).id)
    with pytest.raises(EvidenceError):
        check_proof(change(bundle), sentry.registry)


def test_no_proof_from_tampered_or_waiting_evidence(sentry, log_lines):
    waiting = sentry.ingest(log_lines).alerts[0]["id"]
    with pytest.raises(EvidenceError, match="not on chain yet"):
        sentry.prove(waiting)
    with pytest.raises(EvidenceError, match="No alert"):
        sentry.prove("al_missing")
    changed = tamper(sentry.store)
    with pytest.raises(EvidenceError, match="no longer matches"):
        sentry.prove(changed)
