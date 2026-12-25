# ChainSentry

[![CI](https://github.com/ijlaltauqir/chainsentry/actions/workflows/ci.yml/badge.svg)](https://github.com/ijlaltauqir/chainsentry/actions/workflows/ci.yml)

ChainSentry finds attacks in web server logs with machine learning, then records a fingerprint
of every batch of alerts on a blockchain. If someone later edits or deletes an alert, one
command shows it.

**The problem.** An intruder who gets into a server usually cleans up after themselves. Logs and
alerts sit on the same machine, so they can be edited or deleted, and afterwards nobody can prove
what was there.

| Part | What it does here |
|---|---|
| AI | A random forest names known attacks. An isolation forest flags behaviour that is unusual. |
| Cybersecurity | Detects six kinds of web attack and keeps evidence that holds up after a break-in. |
| Blockchain | A Solidity contract keeps one Merkle root per batch. Nobody can change it, not even its owner. |

![Dashboard after an alert was edited in the database](docs/dashboard.png)

## Try it

You need Python 3.12 or newer. There is nothing else to set up: the demo makes its own traffic
and runs a throwaway blockchain inside the program.

```
git clone https://github.com/ijlaltauqir/chainsentry
cd chainsentry
python -m venv .venv
source .venv/bin/activate
pip install -e ".[demo]"
chainsentry demo
```

On Windows, use `.venv\Scripts\activate` instead of the `source` line.

For the dashboard, run `chainsentry serve --demo` and open the link it prints. Press
**Edit an alert as an intruder** and watch the seal on that batch break.

## Use it on your own logs

It reads the default nginx and Apache access log format. This setup uses a local blockchain node,
which needs Node.js 22 or newer. In one terminal:

```
npm ci
npm run chain
```

In another:

```
chainsentry train
chainsentry deploy
chainsentry scan /var/log/nginx/access.log --anchor
chainsentry verify
```

No log at hand? `chainsentry simulate access.log` writes one.

| Command | What it does |
|---|---|
| `demo` | shows the whole process on simulated traffic |
| `train` | trains the model, measures it and saves it |
| `evaluate --unseen` | also measures attack types that were hidden from training |
| `simulate FILE` | writes a simulated access log |
| `deploy` | puts the evidence contract on the chain |
| `scan LOG` | finds attacks. `--anchor` puts the alerts on chain, `--json` prints them as JSON |
| `anchor` | puts waiting alerts on chain |
| `verify` | compares all stored alerts with the chain |
| `prove ID -o FILE` | writes a proof for one alert, without showing the others |
| `check FILE --contract ADDRESS` | checks a proof from someone else |
| `serve` | runs the dashboard and API |

`verify` and `check` exit with 0 if the evidence is intact, 1 if it was changed and 2 if it could
not be checked, so they work in scripts and cron jobs.

## Real output

An intruder edits one alert in the database to blame another address, and deletes a second one:

```
$ chainsentry verify
Checked 24 alerts against 1 on-chain batches
TAMPERED  Alert al_bd41267849778db0 in batch 0 was modified
TAMPERED  1 of 25 alerts were deleted from batch 0
```

## How it works

```mermaid
flowchart LR
    L[Access log] --> P[Parser]
    P --> F[30 features per request]
    F --> C[Random forest]
    F --> A[Isolation forest]
    C --> G[Alerts with reasons]
    A --> G
    G --> D[(SQLite)]
    G --> M[Merkle root]
    M --> R[EvidenceRegistry contract]
    D --> V{verify}
    R --> V
```

1. **Features.** Each request becomes 30 numbers. Some describe the request itself, such as SQL
   syntax or double encoding. Others describe what the same client did in the last minute, which
   is how brute force and scanning show up.
2. **Detection.** The random forest names the attack. The isolation forest only ever sees normal
   traffic, so it can flag things nobody labelled. Every alert lists the features that mattered
   most for that decision.
3. **Evidence.** Each alert is written as one fixed piece of JSON and hashed. The hashes form a
   Merkle tree, and its root goes on chain together with the fingerprint of the model that raised
   the alerts. The alerts themselves never leave your machine.
4. **Verification.** `verify` hashes the stored alerts again and compares the result with the
   chain. The chain shows *that* a batch changed. The stored hashes help to show *where*.

## How well it detects

These numbers come from `chainsentry evaluate --unseen`. The test traffic uses attack payloads,
scanner paths and search terms that are not in the training traffic.

| Attack | Requests | Detected | Named correctly | Attackers caught | Detected when hidden from training |
|---|---:|---:|---:|---:|---:|
| SQL injection | 309 | 100.0% | 100.0% | 31 of 31 | 88.4% |
| Cross-site scripting | 295 | 93.6% | 83.1% | 32 of 32 | 73.6% |
| Path traversal | 290 | 100.0% | 100.0% | 29 of 29 | 15.9% |
| Command injection | 283 | 100.0% | 100.0% | 28 of 28 | 39.3% |
| Scanning | 1,359 | 98.9% | 98.9% | 31 of 31 | 32.1% |
| Brute force | 1,868 | 99.7% | 98.5% | 30 of 30 | 99.1% |

Precision is 98.4% and recall is 99.1%. There were 72 false alarms in 33,053 normal requests
(0.22%).

**Read these numbers with care.** The traffic is simulated, and the same person wrote the attacks
and the features that look for them. Expect lower scores on real logs. The last column is the
more honest one: it shows how much is still caught when the model has never seen that type of
attack, and for path traversal that is very little.

The first version scored higher and was worse. In the simulated traffic, normal searches always
had three parameters and attacks only one, so the model learned to count parameters and flagged a
search for "O'Reilly books". Now both sides use the same pages, parameters and encodings.

## What an intruder can and cannot do

Each row that says "yes" has a test in [`tests/test_tampering.py`](tests/test_tampering.py) or
[`tests/test_cli.py`](tests/test_cli.py).

| An intruder with full access to the server | Noticed? |
|---|---|
| edits an alert, even by one space | yes, and it names the alert |
| deletes, adds or replaces alerts in a batch | yes |
| edits an alert and also rewrites its hash and the batch root | yes, but only the batch is known |
| deletes a batch, or the whole database | yes |
| invents a batch that was never on chain | yes |
| points the tool at a contract of their own | yes, if you use `verify --contract` with the address you wrote down |
| swaps the model file | the file is refused before it is loaded, unless they also edit its manifest |
| changes or deletes an alert **before** it is anchored | **no**, so anchor often. `verify` shows how many are waiting |
| steals the sensor's key | **no**, they can add false batches, but they still cannot change old ones |

You also have to trust the blockchain node you ask. A local node is good for learning and testing,
but it runs on one machine and forgets everything when it stops. Real protection needs a chain
that the intruder does not control.

## Security choices

- The contract has no function that edits or removes a batch.
- Merkle leaves and inner nodes are hashed with different prefixes, and a node without a partner is
  never paired with itself. This blocks two known forgeries, including the one behind
  CVE-2012-2459 in Bitcoin.
- Every alert holds a random salt, so nobody can guess an alert from a hash in someone else's proof.
- Alerts contain text written by attackers. The dashboard only inserts it as text, and its content
  security policy blocks inline and third-party scripts.
- Every API route needs a key. Without `CHAINSENTRY_API_KEY`, each start makes a new random one.
- The model file is compared with its fingerprint before it is loaded, because model files can run
  code when they are opened.
- Regular expressions are tested against hostile 16 KB lines, so a crafted request cannot stall the
  parser.

## API

Send the key in the `X-API-Key` header.

| Route | What it does |
|---|---|
| `POST /api/logs` | analyses log lines sent as plain text, 10 MB at most |
| `POST /api/anchor` | puts waiting alerts on chain |
| `GET /api/verify` | compares all alerts with the chain |
| `GET /api/state` | returns recent alerts and all batches |
| `GET /api/alerts/{id}/proof` | returns a proof for one alert |

```
curl -H "X-API-Key: $CHAINSENTRY_API_KEY" --data-binary @access.log http://127.0.0.1:8000/api/logs
```

## Settings

| Variable | Use |
|---|---|
| `CHAINSENTRY_API_KEY` | fixed API key, at least 16 characters |
| `CHAINSENTRY_PRIVATE_KEY` | key that signs transactions. Not needed for the local node. Use a test key, never one that holds real money |

## Limits

- It reads logs after the fact and does not block requests.
- Access logs do not contain request bodies, so attacks sent inside a POST body stay invisible.
- Scanning the same log twice stores its alerts twice.
- The contract has tests but no outside audit.
- Do not scan logs you have no right to read. IP addresses can be personal data.

## Development

```
pip install -e ".[dev]"
ruff check .
pytest
npm ci
npm run compile:check
scripts/e2e.sh
```

`pytest` runs 134 tests, including the contract on an in-process blockchain and random inputs for
the parser and the Merkle tree. `scripts/e2e.sh` runs the real commands against a separate
blockchain node and then attacks the database. CI runs all of it on every push.

```
contracts/              the Solidity contract
scripts/                contract build and end-to-end test
src/chainsentry/
  parser.py             access log lines to events
  features.py           events to numbers
  traffic.py            simulated traffic for training and testing
  detector.py           the two models, thresholds and reasons
  evaluate.py           measurements
  evidence.py           alerts and their hashes
  merkle.py             Merkle tree and proofs
  chain.py              contract client
  store.py              SQLite storage
  service.py            ingest, anchor, verify and prove
  api.py, static/       HTTP API and dashboard
  cli.py                commands
tests/
```

## License

[MIT](LICENSE)
