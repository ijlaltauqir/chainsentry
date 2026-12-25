"""Command line interface."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import secrets
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from chainsentry import __version__
from chainsentry.chain import ChainError, Registry, connect
from chainsentry.detector import Detector, ModelError
from chainsentry.evaluate import evaluate, format_report, unseen_family_recall
from chainsentry.service import EvidenceError, Sentry, Verification, check_proof
from chainsentry.store import Store
from chainsentry.traffic import TrafficGenerator

DEFAULT_RPC = "http://127.0.0.1:8545"
KEY_VARIABLE = "CHAINSENTRY_PRIVATE_KEY"
OK, TAMPERED, FAILED = 0, 1, 2


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return int(args.run(args))
    except (ChainError, EvidenceError, ModelError, OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return FAILED


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="chainsentry", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument(
        "--state", type=Path, default=Path(".chainsentry"), help="folder for the model and database"
    )
    commands = parser.add_subparsers(required=True, metavar="COMMAND")

    def add(name: str, run, help_text: str) -> argparse.ArgumentParser:
        command = commands.add_parser(name, help=help_text, description=help_text)
        command.set_defaults(run=run)
        return command

    add("demo", _demo, "show the whole process on simulated traffic, with nothing to set up")

    command = add("train", _train, "train the detection model")
    command.add_argument("--seed", type=int, default=7)

    command = add("evaluate", _evaluate, "measure the model on traffic it has not seen")
    command.add_argument("--unseen", action="store_true", help="also hide each attack type in turn")

    command = add("simulate", _simulate, "write a simulated access log to try the tool on")
    command.add_argument("output", type=Path)
    command.add_argument("--sessions", type=int, default=300)
    command.add_argument("--attacks", type=int, default=18)
    command.add_argument("--seed", type=int, default=42)

    command = add("deploy", _deploy, "deploy the evidence contract")
    command.add_argument("--rpc-url", default=DEFAULT_RPC)

    command = add("scan", _scan, "find attacks in an access log")
    command.add_argument("log", type=Path)
    command.add_argument("--anchor", action="store_true", help="put the alerts on chain right away")
    command.add_argument("--json", action="store_true", help="print the alerts as JSON")

    add("anchor", _anchor, "put waiting alerts on chain")

    command = add("verify", _verify, "check all stored evidence against the chain")
    command.add_argument("--contract", help="contract address you wrote down when deploying")

    command = add("prove", _prove, "write a proof file for one alert")
    command.add_argument("alert_id")
    command.add_argument("-o", "--output", type=Path, required=True)

    command = add("check", _check, "check a proof file from someone else")
    command.add_argument("proof", type=Path)
    command.add_argument("--contract", required=True, help="address from a source you trust")
    command.add_argument("--rpc-url", default=DEFAULT_RPC)

    command = add("serve", _serve, "run the dashboard and API")
    command.add_argument("--host", default="127.0.0.1")
    command.add_argument("--port", type=int, default=8000)
    command.add_argument("--demo", action="store_true", help="use simulated data")
    return parser


# --- shared helpers ---


def _detector(state: Path) -> Detector:
    return Detector.load(state)


def _registry(state: Path, contract: str | None = None) -> Registry:
    path = state / "registry.json"
    if not path.exists():
        raise EvidenceError("No contract is set up. Run: chainsentry deploy")
    config = json.loads(path.read_text())
    if contract and contract.lower() != config["address"].lower():
        raise EvidenceError(
            f"{path} names contract {config['address']}, not {contract}. "
            "Someone may have swapped the registry."
        )
    registry = Registry(connect(config["rpc_url"]), config["address"], os.environ.get(KEY_VARIABLE))
    if registry.chain_id != config["chain_id"]:
        raise EvidenceError("The node is on a different chain from the one used to deploy")
    return registry


@contextmanager
def _sentry(
    state: Path, detector: Detector | None = None, registry: Registry | None = None
) -> Iterator[Sentry]:
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    store = Store(state / "evidence.db")
    try:
        yield Sentry(store, detector, registry)
    finally:
        store.close()


def _print_alerts(alerts: list[dict]) -> None:
    for a in alerts:
        print(
            f"{a['severity'].upper():<9} {a['category']:<18} {a['source_ip']:<16} "
            f"{a['request_count']:>4} requests  {a['confidence_percent']:>3}%  {a['id']}"
        )


def _print_verification(result: Verification) -> int:
    print(
        f"Checked {result.alerts_checked} alerts against {result.batches_checked} on-chain batches"
    )
    if result.pending:
        print(f"{result.pending} alerts are not on chain yet, so they are not protected yet")
    for finding in result.findings:
        print(f"TAMPERED  {finding.message}")
    if result.intact:
        print("Every anchored alert matches the chain")
        return OK
    return TAMPERED


# --- commands ---


def _train(args: argparse.Namespace) -> int:
    detector = Detector.train(args.seed)
    fingerprint = detector.save(args.state)
    print(format_report(evaluate(detector)))
    print(f"\nSaved the model to {args.state}\nFingerprint {fingerprint}")
    return OK


def _evaluate(args: argparse.Namespace) -> int:
    print(format_report(evaluate(_detector(args.state))))
    if args.unseen:
        print("\nAttack type hidden from training, then tested:")
        for name, (flagged, novel) in unseen_family_recall().items():
            print(f"{name:<18} {flagged:>6.1%} flagged ({novel:.1%} by the anomaly model alone)")
    return OK


def _simulate(args: argparse.Namespace) -> int:
    samples = TrafficGenerator(args.seed, "test").generate(args.sessions, args.attacks)
    args.output.write_text("".join(s.event.raw + "\n" for s in samples), encoding="utf-8")
    print(f"Wrote {len(samples)} log lines to {args.output}")
    return OK


def _deploy(args: argparse.Namespace) -> int:
    path = args.state / "registry.json"
    if path.exists():
        raise EvidenceError(f"{path} already names a contract. Move it away to deploy a new one.")
    registry = Registry.deploy(connect(args.rpc_url), os.environ.get(KEY_VARIABLE))
    args.state.mkdir(parents=True, exist_ok=True, mode=0o700)
    config = {
        "rpc_url": args.rpc_url,
        "address": registry.address,
        "chain_id": registry.chain_id,
    }
    path.write_text(json.dumps(config, indent=2) + "\n")
    print(f"Deployed EvidenceRegistry at {registry.address} on chain {registry.chain_id}")
    print("Write the address down somewhere other than this machine. `verify` can check it.")
    return OK


def _scan(args: argparse.Namespace) -> int:
    registry = _registry(args.state) if args.anchor else None
    with _sentry(args.state, _detector(args.state), registry) as sentry:
        with args.log.open(encoding="utf-8", errors="backslashreplace") as lines:
            result = sentry.ingest(lines)
        if args.json:
            print(json.dumps(result.alerts, indent=2))
        else:
            _print_alerts(result.alerts)
            skipped = f" ({result.skipped} unreadable lines skipped)" if result.skipped else ""
            print(f"\n{len(result.alerts)} alerts from {result.events} requests{skipped}")
        return _anchor_now(sentry, quiet=args.json) if args.anchor else OK


def _anchor(args: argparse.Namespace) -> int:
    with _sentry(args.state, registry=_registry(args.state)) as sentry:
        return _anchor_now(sentry)


def _anchor_now(sentry: Sentry, quiet: bool = False) -> int:
    batches = sentry.anchor()
    if not quiet:
        for b in batches:
            print(f"Anchored batch {b.chain_batch_id}: {b.alert_count} alerts, root 0x{b.root}")
        if not batches:
            print("No alerts are waiting")
    return OK


def _verify(args: argparse.Namespace) -> int:
    with _sentry(args.state, registry=_registry(args.state, args.contract)) as sentry:
        return _print_verification(sentry.verify())


def _prove(args: argparse.Namespace) -> int:
    with _sentry(args.state, registry=_registry(args.state)) as sentry:
        bundle = sentry.prove(args.alert_id)
    args.output.write_text(json.dumps(bundle, indent=2) + "\n")
    print(f"Wrote {args.output}. It reveals this one alert and nothing about the others.")
    return OK


def _check(args: argparse.Namespace) -> int:
    registry = Registry(connect(args.rpc_url), args.contract)
    try:
        bundle = json.loads(args.proof.read_text())
    except ValueError as error:
        raise EvidenceError("This is not a valid proof file") from error
    try:
        batch = check_proof(bundle, registry)
    except EvidenceError as error:
        print(f"REJECTED  {error}")
        return TAMPERED
    when = datetime.fromtimestamp(batch.anchored_at, UTC)
    print(f"VALID  anchored by {batch.sensor} at {when:%Y-%m-%d %H:%M:%S} UTC in batch {batch.id}")
    _print_alerts([json.loads(bundle["alert"])])
    return OK


def _demo(args: argparse.Namespace) -> int:
    from chainsentry.demo import demo_sentry, tamper

    print("1. Training the model and measuring it on attacks it has not seen\n")
    detector = Detector.train()
    detector.save(args.state)
    print(format_report(evaluate(detector)))
    print("\n2. Analysing simulated traffic and putting the alerts on a local blockchain\n")
    sentry = demo_sentry(detector)
    _print_alerts([a.data for a in reversed(sentry.store.recent_alerts(8))])
    print(f"... {sentry.store.alert_count()} alerts in total\n")
    _print_verification(sentry.verify())
    print("\n3. An intruder edits one alert in the database to blame another address\n")
    print(f"Changed {tamper(sentry.store)}")
    outcome = _print_verification(sentry.verify())
    sentry.store.close()
    return OK if outcome == TAMPERED else FAILED


def _serve(args: argparse.Namespace) -> int:
    if not args.demo:
        with _sentry(args.state, _detector(args.state), _registry(args.state)) as sentry:
            return _run_server(sentry, args)

    from chainsentry.demo import demo_sentry

    try:
        detector = _detector(args.state)
    except ModelError:
        print("Training a model first, this takes a few seconds")
        detector = Detector.train()
        detector.save(args.state)
    return _run_server(demo_sentry(detector), args)


def _run_server(sentry: Sentry, args: argparse.Namespace) -> int:
    import uvicorn

    from chainsentry.api import create_app

    key = os.environ.get("CHAINSENTRY_API_KEY") or secrets.token_urlsafe(24)
    app = create_app(sentry, key, args.demo)
    # The key sits after the #, which browsers never send over the network.
    print(f"Dashboard: http://{args.host}:{args.port}/#key={key}", flush=True)
    if not _is_loopback(args.host):
        print("Warning: this address is reachable from other machines and uses plain HTTP.")
        print("Put a TLS reverse proxy in front of it.", flush=True)
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    return OK


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"
