# PQ Account

An experimental ERC-4337 smart-account project that combines a classical
secp256k1 signature with an ML-DSA-44 post-quantum signature. It includes
direct on-chain lattice verification and an SP1 zkVM proof variant.

## Contracts

| Contract | Purpose |
| --- | --- |
| `src/HybridAccount.sol` | Requires valid classical and ML-DSA-44 signatures |
| `src/HybridAccountZK.sol` | Requires a valid classical signature and bound SP1 proof |
| `src/Counter.sol` | Minimal execution target for tests and demos |
| `src/GasMeter.sol` | Gas measurement helper |

## Requirements

- Foundry: `forge`, `cast`, and `anvil`
- Python 3.10+
- Initialized Git submodules
- Optional: an ML-DSA signer host and ESP32-S3 for live hardware demos

Initialize dependencies from the repository root:

```shell
git submodule update --init --recursive
forge build
```

## Tests

Run the Forge suite:

```shell
forge test
```

Tests that use externally generated ML-DSA artifacts require environment
variables:

```shell
export MLDSA_PK_TUPLE="$(cat pk_tuple_hex.txt)"
export MLDSA_SIG_FIXED="<fixed-hash-signature-hex>"
export MLDSA_SIG_UOP="<user-operation-signature-hex>"
forge test
```

Do not commit private keys or generated deployment secrets.
Copy `.env.example` as a template, but load environment variables through your
shell or secret manager rather than committing `.env` files.

## Local end-to-end demo

Start Anvil in a separate terminal:

```shell
anvil
```

Provide a private key for the local deployment account and run the demo:

```shell
export ANVIL_PRIVATE_KEY="<anvil-test-private-key>"
python3 scripts/e2e_anvil.py --host-sign
```

The `--host-sign` mode uses the in-repository Python ML-DSA implementation.
Hardware mode expects a compatible serial signer and the signer host module
through `PQ_SIGNER_HOST`.

## Sepolia demo

Set the RPC URL and deployment private key explicitly:

```shell
export SEPOLIA_RPC="https://your-sepolia-rpc.example"
export DEPLOYER_PRIVATE_KEY="<testnet-private-key>"
python3 scripts/e2e_sepolia.py --host-sign
```

Never use a funded mainnet key for tests or demos. Keep private keys outside the
repository and out of command history when possible.

## Python utilities

Encode an ML-DSA-44 public key for `ZKNOX_dilithium.setKey`:

```shell
python3 scripts/prepare_pk.py test/fixtures/pk.bin
```

## Security status

This repository is a research implementation, not a production wallet. Before
production use, conduct independent cryptographic, smart-contract, and hardware
security reviews. In particular, verify nonce handling, signature malleability,
EntryPoint integration, key storage, proof verification, and upgrade controls.

The detailed research notes are in [REPORT.md](REPORT.md).
