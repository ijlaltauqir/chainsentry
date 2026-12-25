"""Client for the EvidenceRegistry contract."""

from __future__ import annotations

import ast
import json
import re
from dataclasses import dataclass
from functools import cache
from importlib.resources import files
from typing import Any

from eth_account import Account
from eth_utils import keccak
from web3 import Web3
from web3.exceptions import ContractCustomError, ContractLogicError, Web3Exception
from web3.middleware import SignAndSendRawMiddlewareBuilder

RECEIPT_TIMEOUT = 120

_CALL_ERRORS: tuple[type[Exception], ...] = (ContractLogicError, Web3Exception, OSError)
try:  # the in-process chain is optional and reports refusals with an exception of its own
    from eth_tester.exceptions import TransactionFailed as _TesterFailure

    _CALL_ERRORS += (_TesterFailure,)
except ImportError:
    pass


class ChainError(RuntimeError):
    """The chain could not be reached, or the contract refused the call."""


@dataclass(frozen=True, slots=True)
class ChainBatch:
    id: int
    root: bytes
    model_hash: bytes
    sensor: str
    anchored_at: int  # Unix time of the block
    alert_count: int


@cache
def _artifact() -> dict[str, Any]:
    text = files("chainsentry").joinpath("EvidenceRegistry.json").read_text("utf-8")
    artifact: dict[str, Any] = json.loads(text)
    return artifact


@cache
def _error_names() -> dict[str, str]:
    """Map the first four bytes of a contract error to its name."""
    return {
        "0x" + keccak(text=f"{e['name']}()")[:4].hex(): e["name"]
        for e in _artifact()["abi"]
        if e["type"] == "error"
    }


def connect(rpc_url: str) -> Web3:
    w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 20}))
    if not w3.is_connected():
        raise ChainError(f"No blockchain node answered at {rpc_url}")
    return w3


def local_chain() -> Web3:
    """A throwaway blockchain inside this process. It disappears when the process ends."""
    try:
        from web3 import EthereumTesterProvider

        return Web3(EthereumTesterProvider())
    except ImportError as error:
        raise ChainError("Install the demo extra first: pip install 'chainsentry[demo]'") from error


def _account(w3: Web3, private_key: str | None) -> str:
    """Pick the sending account: the given key, or the first account the node unlocks."""
    if private_key:
        try:
            signer = Account.from_key(private_key)
        except Exception:
            # Raised without the original error, which can contain part of the key.
            raise ChainError("CHAINSENTRY_PRIVATE_KEY is not a valid private key") from None
        w3.middleware_onion.inject(SignAndSendRawMiddlewareBuilder.build(signer), layer=0)
        return str(signer.address)
    accounts = w3.eth.accounts
    if not accounts:
        raise ChainError("The node has no unlocked account. Set CHAINSENTRY_PRIVATE_KEY.")
    return str(accounts[0])


class Registry:
    def __init__(self, w3: Web3, address: str, private_key: str | None = None):
        if not Web3.is_address(address):
            raise ChainError(f"Not a contract address: {address}")
        self.w3 = w3
        self.address = str(Web3.to_checksum_address(address))
        self.sender = _account(w3, private_key)
        self.contract = w3.eth.contract(address=self.address, abi=_artifact()["abi"])
        if not w3.eth.get_code(self.address):
            raise ChainError(f"There is no contract at {self.address} on this chain")

    @classmethod
    def deploy(cls, w3: Web3, private_key: str | None = None) -> Registry:
        sender = _account(w3, private_key)
        artifact = _artifact()
        factory = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"])
        receipt = _send(w3, factory.constructor(), sender)
        registry = cls.__new__(cls)
        registry.w3, registry.sender = w3, sender
        registry.address = str(receipt["contractAddress"])
        registry.contract = w3.eth.contract(address=registry.address, abi=artifact["abi"])
        return registry

    @property
    def chain_id(self) -> int:
        return int(self.w3.eth.chain_id)

    def anchor(self, root: bytes, model_hash: bytes, alert_count: int) -> tuple[int, str]:
        """Write one batch. Returns its id on chain and the transaction hash."""
        call = self.contract.functions.anchor(root, model_hash, alert_count)
        receipt = _send(self.w3, call, self.sender)
        event = self.contract.events.BatchAnchored().process_receipt(receipt)[0]
        return int(event["args"]["batchId"]), Web3.to_hex(receipt["transactionHash"])

    def set_sensor(self, address: str, allowed: bool) -> None:
        call = self.contract.functions.setSensor(Web3.to_checksum_address(address), allowed)
        _send(self.w3, call, self.sender)

    def find(self, root: bytes) -> int | None:
        found, batch_id = _call(self.contract.functions.findBatch(root))
        return int(batch_id) if found else None

    def batch(self, batch_id: int) -> ChainBatch:
        root, model, sensor, when, count = _call(self.contract.functions.getBatch(batch_id))
        return ChainBatch(batch_id, bytes(root), bytes(model), str(sensor), int(when), int(count))

    def batches(self) -> list[ChainBatch]:
        return [self.batch(i) for i in range(int(_call(self.contract.functions.batchCount())))]

    def verify_alert(self, batch_id: int, alert_hash: bytes, proof: list[bytes]) -> bool:
        return bool(_call(self.contract.functions.verifyAlert(batch_id, alert_hash, proof)))


def _describe(error: Exception) -> str:
    name = _error_names().get(_revert_selector(error))
    return f"The contract refused: {name}" if name else f"The chain call failed: {error}"


def _revert_selector(error: Exception) -> str:
    """The four bytes that identify a contract error, as hex."""
    if isinstance(error, ContractCustomError):
        return str(error.data or error)[:10]
    # The in-process chain only gives the bytes as Python text: execution reverted: b'...'
    text = re.search(r"b(['\"]).*\1$", str(error), re.DOTALL)
    return "0x" + ast.literal_eval(text[0])[:4].hex() if text else ""


def _call(function: Any) -> Any:
    try:
        return function.call()
    except _CALL_ERRORS as error:
        raise ChainError(_describe(error)) from error


def _send(w3: Web3, function: Any, sender: str) -> Any:
    try:
        if hasattr(function, "call"):  # a dry run first: a refusal then costs no gas
            function.call({"from": sender})
        tx = function.transact({"from": sender})
        receipt = w3.eth.wait_for_transaction_receipt(tx, timeout=RECEIPT_TIMEOUT)
    except _CALL_ERRORS as error:
        raise ChainError(_describe(error)) from error
    if receipt["status"] != 1:
        raise ChainError("The transaction was included in a block but failed")
    return receipt
