// Compiles EvidenceRegistry.sol and writes the artifact that the Python package ships.
// `--check` compiles again and fails if the committed artifact does not match the source.
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import solc from "solc";

const path = (p) => fileURLToPath(new URL(`../${p}`, import.meta.url));
const SOURCE = "contracts/EvidenceRegistry.sol";
const ARTIFACT = "src/chainsentry/EvidenceRegistry.json";

// Same line endings everywhere, so the bytecode is identical on Windows and Linux.
const content = readFileSync(path(SOURCE), "utf8").replaceAll("\r\n", "\n");
const output = JSON.parse(
  solc.compile(
    JSON.stringify({
      language: "Solidity",
      sources: { [SOURCE]: { content } },
      settings: {
        optimizer: { enabled: true, runs: 200 },
        evmVersion: "paris",
        outputSelection: { "*": { "*": ["abi", "evm.bytecode.object"] } },
      },
    }),
  ),
);

for (const e of output.errors ?? []) console.error(e.formattedMessage);
if ((output.errors ?? []).length > 0) process.exit(1); // warnings fail the build too

const contract = output.contracts[SOURCE].EvidenceRegistry;
const artifact =
  JSON.stringify(
    {
      contractName: "EvidenceRegistry",
      compiler: solc.version(),
      sourceSha256: createHash("sha256").update(content).digest("hex"),
      abi: contract.abi,
      bytecode: `0x${contract.evm.bytecode.object}`,
    },
    null,
    2,
  ) + "\n";

if (process.argv.includes("--check")) {
  const committed = readFileSync(path(ARTIFACT), "utf8").replaceAll("\r\n", "\n");
  if (committed !== artifact) {
    console.error(`${ARTIFACT} is out of date. Run: npm run compile`);
    process.exit(1);
  }
  console.log("Artifact matches the source.");
} else {
  writeFileSync(path(ARTIFACT), artifact);
  console.log(`Wrote ${ARTIFACT} (${contract.evm.bytecode.object.length / 2} bytes)`);
}
