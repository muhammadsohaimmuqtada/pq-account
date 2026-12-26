#!/usr/bin/env python3
"""Live end-to-end on REAL Sepolia with the ESP32 signing the userOpHash.

Prereqs:
  - DEPLOYER_PRIVATE_KEY set to a funded testnet key
  - SEPOLIA_RPC set to a reachable Sepolia RPC
  - the board on /dev/ttyUSB0
Uses the canonical ERC-4337 v0.7 EntryPoint already on Sepolia.
Deploys: verifier, HybridAccount impl+proxy, Counter; registers the device
key (setKey/SSTORE2); device signs the userOpHash; EOA signs the same hash;
handleOps executes; counter incremented; gas parsed from UserOperationEvent.
"""
import os
import re
import subprocess
import sys
import tempfile
import time

signer_host = os.environ.get("PQ_SIGNER_HOST")
if signer_host:
    sys.path.insert(0, signer_host)

from web3 import Web3
from eth_abi import encode as abi_encode, decode as abi_decode
from eth_account import Account
from eth_account.messages import encode_defunct

RPC = os.environ.get("SEPOLIA_RPC")
DEPLOYER_KEY = os.environ.get("DEPLOYER_PRIVATE_KEY")
PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CANONICAL_EP = "0x0000000071727De22E5E9d8BAf0edAc6f37da032"
SERIAL = os.environ.get("SIGNER_SERIAL", "/dev/ttyUSB0")

if not RPC:
    raise RuntimeError("Set SEPOLIA_RPC to a Sepolia RPC URL")
if not DEPLOYER_KEY:
    raise RuntimeError("Set DEPLOYER_PRIVATE_KEY to a testnet deployment private key")

w3 = Web3(Web3.HTTPProvider(RPC))
if not w3.is_connected():
    raise RuntimeError("Sepolia RPC is not reachable")
if w3.eth.chain_id != 11155111:
    raise RuntimeError(f"wrong chain: {w3.eth.chain_id}")

ENV = dict(os.environ)
ENV["PATH"] = os.path.expanduser("~/.foundry/bin") + ":" + ENV["PATH"]


def sel(signature):
    return Web3.keccak(text=signature)[:4]


def forge_create(artifact, args=None):
    cmd = ["forge", "create", artifact, "--rpc-url", RPC,
           "--private-key", DEPLOYER_KEY, "--broadcast"]
    if args:
        cmd += ["--constructor-args"] + args
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=PROJECT, env=ENV)
    if r.returncode != 0:
        print(r.stdout[-2000:], r.stderr[-2000:])
        raise RuntimeError(f"forge create failed for {artifact}")
    m = re.search(r"Deployed to: (0x[0-9a-fA-F]{40})", r.stdout)
    if not m:
        raise RuntimeError(f"no deployed address for {artifact}")
    return Web3.to_checksum_address(m.group(1))


def send(to, data=b"", value=0, gas=1_000_000):
    eoa = Account.from_key(DEPLOYER_KEY).address
    base = w3.eth.get_block("latest")["baseFeePerGas"]
    tx = {
        "to": Web3.to_checksum_address(to) if to else None,
        "data": data,
        "value": value,
        "gas": gas,
        "maxFeePerGas": base + 3 * 10**8,
        "maxPriorityFeePerGas": 10**8,
        "chainId": 11155111,
        "nonce": w3.eth.get_transaction_count(eoa),
    }
    signed = Account.sign_transaction(tx, DEPLOYER_KEY)
    h = w3.eth.send_raw_transaction(signed.raw_transaction)
    print(f"      tx {h.hex()} sent, waiting ...")
    rc = w3.eth.wait_for_transaction_receipt(h, timeout=300)
    if rc["status"] != 1:
        try:
            w3.eth.call({"from": eoa, "to": Web3.to_checksum_address(to) if to else None,
                         "data": data, "gas": gas, "value": value})
        except Exception as e:
            print("SIMULATION:", str(e)[:300])
        raise AssertionError(f"tx failed: {h.hex()}")
    return rc


def pack128(lo, hi):
    return (int(lo) << 128) | int(hi)


OP_TUPLE = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"


def main():
    print("=== live e2e: hybrid PQ account on SEPOLIA ===")
    eoa = Account.from_key(DEPLOYER_KEY).address
    bal = w3.eth.get_balance(eoa)
    print(f"deployer {eoa} | balance {bal / 10**18:.4f} ETH")
    assert bal >= 3 * 10**16, "fund the deployer first (Chainlink or Google Cloud faucet)"

    host_sign = "--host-sign" in sys.argv
    ser = None
    host_sk = None

    if host_sign:
        print("[1/7] MODE --host-sign (no device): ML-DSA key generated on host")
        sys.path.insert(0, os.path.join(PROJECT, "pyref"))
        from dilithium_py.dilithium.default_parameters import Dilithium2 as D
        mldsa_pk, host_sk = D.keygen()
        mldsa_pk, host_sk = bytes(mldsa_pk), bytes(host_sk)
    else:
        print("[1/7] opening serial session; fetching the device's ML-DSA-44 key ...")
        import serial
        try:
            from pq_client import fetch_keys, device_sign
        except ImportError as exc:
            raise RuntimeError(
                "Hardware signing requires pq_client. Set PQ_SIGNER_HOST to its host module directory."
            ) from exc
        ser = serial.Serial(SERIAL, 115200, timeout=1)
        ser.dtr = False
        ser.rts = False
        time.sleep(15)  # full boot + on-board benchmark settle (bench takes ~12s)
        mldsa_pk = None
        for attempt in range(3):
            try:
                mldsa_pk, _ = fetch_keys(ser)
                break
            except TimeoutError:
                print(f"      no response (attempt {attempt + 1}/3), retrying ...")
                time.sleep(3)
        if mldsa_pk is None:
            raise RuntimeError("device not responding to the keys request")
        print(f"      device pk: {len(mldsa_pk)} B, head {mldsa_pk[:8].hex()}")

    print("[2/7] encoding pk for the verifier ...")
    with tempfile.NamedTemporaryFile(suffix=".bin") as f:
        f.write(mldsa_pk)
        f.flush()
        pk_file = f.name
        r = subprocess.run(["/usr/bin/python3", os.path.join(PROJECT, "scripts", "prepare_pk.py"), pk_file],
                           capture_output=True, text=True)
        if r.returncode != 0:
            print(r.stderr[-1500:])
            raise RuntimeError("prepare_pk failed")
        pk_tuple = bytes.fromhex(r.stdout.strip())
    print(f"      ABI tuple: {len(pk_tuple)} B")

    print("[3/7] deploying verifier, account implementation, counter ...")
    if len(w3.eth.get_code(Web3.to_checksum_address(CANONICAL_EP))) == 0:
        raise RuntimeError("canonical EntryPoint missing on Sepolia?")
    entry_point = Web3.to_checksum_address(CANONICAL_EP)
    verifier = forge_create("lib/ethdilithium/src/ZKNOX_dilithium.sol:ZKNOX_dilithium")
    impl = forge_create("src/HybridAccount.sol:HybridAccount", args=[entry_point, verifier])
    counter = forge_create("src/Counter.sol:Counter")
    print(f"      EntryPoint {entry_point} (canonical)\n      verifier   {verifier}\n"
          f"      account    {impl}\n      counter    {counter}")

    print("[4/7] registering the device key on-chain; creating the account ...")
    vnonce = w3.eth.get_transaction_count(verifier)
    send(verifier, sel("setKey(bytes)") + abi_encode(["bytes"], [pk_tuple]), gas=5_000_000)
    import rlp
    pointer20 = Web3.keccak(rlp.encode([bytes.fromhex(verifier[2:].lower()), vnonce]))[12:]
    init = sel("initialize(address,bytes)") + abi_encode(["address", "bytes"], [eoa, pointer20])
    account = forge_create("lib/openzeppelin-contracts/contracts/proxy/ERC1967/ERC1967Proxy.sol:ERC1967Proxy",
                           args=[impl, "0x" + init.hex()])
    available = w3.eth.get_balance(eoa)
    deposit = min(2 * 10**16, available - 15 * 10**15)
    if deposit <= 0:
        raise RuntimeError("insufficient balance to fund the smart account and cover deployment gas")
    send(entry_point, sel("depositTo(address)") + abi_encode(["address"], [account]), value=deposit)
    print(f"      smart account: {account} | deposit {deposit / 10**18:.3f} ETH")

    print("[5/7] building userOp; the DEVICE signs the userOpHash ...")
    call_data = sel("execute(address,uint256,bytes)") + abi_encode(
        ["address", "uint256", "bytes"], [counter, 0, sel("inc()")])
    op = (
        account, 0, b"", call_data,
        pack128(12_000_000, 500_000).to_bytes(32, "big"),   # verification | call gas
        100_000,                                            # preVerificationGas
        pack128(2 * 10**8, 12 * 10**8).to_bytes(32, "big"),  # account pays: priority 0.2 / maxFee 1.2 gwei
        b"", b"",
    )
    data = sel(f"getUserOpHash({OP_TUPLE})") + abi_encode([OP_TUPLE], [op])
    user_op_hash = abi_decode(["bytes32"], w3.eth.call({"to": entry_point, "data": data}))[0]
    print(f"      userOpHash: {user_op_hash.hex()}")

    if host_sign:
        mldsa_sig = bytes(D.sign(host_sk, user_op_hash))
        print(f"      host ML-DSA sig: {len(mldsa_sig)} B")
    else:
        mldsa_sig, _, _ = device_sign(ser, user_op_hash, auto=True, timeout=60)
        print(f"      device ML-DSA sig: {len(mldsa_sig)} B")

    print("[6/7] EOA signs the same hash; submitting handleOps to SEPOLIA ...")
    classical = Account.sign_message(encode_defunct(user_op_hash), DEPLOYER_KEY)
    csig = classical.r.to_bytes(32, "big") + classical.s.to_bytes(32, "big") + bytes([classical.v])
    signed_op = op[:8] + (csig + mldsa_sig,)
    handle = sel(f"handleOps({OP_TUPLE}[],address)") + abi_encode(
        [OP_TUPLE + "[]", "address"], [[signed_op], eoa])
    rc = send(entry_point, handle, gas=13_000_000)
    print(f"      tx confirmed in block {rc['blockNumber']}")

    print("[7/7] results ...")
    cnt = int(w3.eth.call({"to": counter, "data": sel("count()")}).hex(), 16)
    event_topic = Web3.keccak(text="UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)")
    gas_used = gas_cost = success = None
    for log in rc["logs"]:
        if log["address"] == entry_point and log["topics"][0] == event_topic:
            _, success, gas_cost, gas_used = abi_decode(
                ["uint256", "bool", "uint256", "uint256"], bytes(log["data"]))
    print()
    print("=== RESULT ===")
    print(f"counter.count() = {cnt}  (executed through ERC-4337 on Sepolia)")
    print(f"UserOperationEvent: success={success} actualGasUsed={gas_used} actualGasCost={gas_cost} wei")
    if ser:
        ser.close()
    return 0 if cnt == 1 else 1


if __name__ == "__main__":
    sys.exit(main())
