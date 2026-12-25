import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from chainsentry import cli
from chainsentry.chain import Registry, local_chain


@pytest.fixture
def run(tmp_path, monkeypatch, capsys):
    """Run commands in one folder against one local chain."""
    chain = local_chain()
    monkeypatch.setattr(cli, "connect", lambda _url: chain)
    monkeypatch.delenv(cli.KEY_VARIABLE, raising=False)
    monkeypatch.chdir(tmp_path)

    def command(*args):
        code = cli.main([str(a) for a in args])
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    command.chain = chain
    command.state = tmp_path / ".chainsentry"
    return command


@pytest.fixture
def ready(run, detector):
    detector.save(run.state)
    assert run("deploy")[0] == 0
    assert run("simulate", "access.log", "--sessions", 60, "--attacks", 8)[0] == 0
    return run


def test_full_workflow(ready):
    code, out, _ = ready("scan", "access.log")
    assert code == 0
    assert "alerts from" in out
    assert "not protected yet" in ready("verify")[1]
    assert "Anchored batch 0" in ready("anchor")[1]
    assert "No alerts are waiting" in ready("anchor")[1]
    code, out, _ = ready("verify")
    assert code == 0
    assert "Every anchored alert matches the chain" in out


def test_json_output_then_proof_for_an_outsider(ready):
    code, out, _ = ready("scan", "access.log", "--anchor", "--json")
    assert code == 0
    alert_id = json.loads(out)[0]["id"]
    contract = json.loads((ready.state / "registry.json").read_text())["address"]
    assert ready("prove", alert_id, "-o", "proof.json")[0] == 0
    code, out, _ = ready("check", "proof.json", "--contract", contract)
    assert code == 0
    assert out.startswith("VALID")

    proof = Path("proof.json")
    proof.write_text(proof.read_text().replace('request_count\\":', 'request_count\\":9'))
    code, out, _ = ready("check", "proof.json", "--contract", contract)
    assert code == 1
    assert out.startswith("REJECTED")
    proof.write_text("not json")
    assert ready("check", "proof.json", "--contract", contract)[0] == 2


def test_verify_exits_with_1_after_tampering(ready):
    ready("scan", "access.log", "--anchor")
    with closing(sqlite3.connect(ready.state / "evidence.db")) as db, db:
        db.execute("DELETE FROM alerts WHERE seq = 1")
    code, out, _ = ready("verify")
    assert code == 1
    assert "TAMPERED  1 of" in out


def test_swapped_contract_is_noticed(ready):
    config = json.loads((ready.state / "registry.json").read_text())
    fake = Registry.deploy(ready.chain).address
    (ready.state / "registry.json").write_text(json.dumps({**config, "address": fake}))
    code, _, err = ready("verify", "--contract", config["address"])
    assert code == 2
    assert "swapped" in err


def test_wrong_chain_is_noticed(ready):
    config = json.loads((ready.state / "registry.json").read_text())
    (ready.state / "registry.json").write_text(json.dumps({**config, "chain_id": 1}))
    assert "different chain" in ready("verify")[2]


def test_deploy_does_not_replace_a_contract(ready):
    code, _, err = ready("deploy")
    assert code == 2
    assert "already names a contract" in err


@pytest.mark.parametrize(
    "command", [["anchor"], ["verify"], ["scan", "x.log"], ["scan", "missing"]]
)
def test_clear_errors_before_setup(run, command):
    code, _, err = run(*command)
    assert code == 2
    assert err.startswith("error: ")
    assert "Traceback" not in err


def test_demo(run):
    code, out, _ = run("demo")
    assert code == 0
    assert out.index("Every anchored alert matches") < out.index("TAMPERED")


@pytest.mark.parametrize(
    ("host", "expected"),
    [("127.0.0.1", True), ("::1", True), ("localhost", True), ("192.0.2.1", False)],
)
def test_loopback(host, expected):
    assert cli._is_loopback(host) is expected
