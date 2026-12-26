#!/usr/bin/env python3
"""Live end-to-end on anvil for the hybrid PQ account:

  deploy (EntryPoint, verifier, HybridAccount impl+proxy, Counter)
  -> register the ESP32 device's ML-DSA-44 key on-chain (setKey)
  -> build a userOp, compute its v0.7 userOpHash
  -> the DEVICE signs the userOpHash (serial, same session as the key fetch)
  -> the EOA (classical hot key) signs the same userOpHash
  -> EntryPoint.handleOps executes the call
  -> counter incremented + gas parsed from UserOperationEvent

EOA/owner = the account derived from ANVIL_PRIVATE_KEY.
"""
import json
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

RPC = "http://127.0.0.1:8545"
EOA_KEY = os.environ.get("ANVIL_PRIVATE_KEY")
SERIAL = os.environ.get("SIGNER_SERIAL", "/dev/ttyUSB0")
PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

w3 = Web3(Web3.HTTPProvider(RPC))
if not w3.is_connected():
    raise RuntimeError("Anvil is not reachable at http://127.0.0.1:8545")
if not EOA_KEY:
    raise RuntimeError("Set ANVIL_PRIVATE_KEY to the private key for the Anvil deployment account")

EOA = Account.from_key(EOA_KEY).address

ENV = dict(os.environ)
ENV["PATH"] = os.path.expanduser("~/.foundry/bin") + ":" + ENV["PATH"]


def sel(signature):
    return Web3.keccak(text=signature)[:4]


def forge_create(artifact, args=None):
    cmd = ["forge", "create", artifact, "--rpc-url", RPC, "--private-key", EOA_KEY, "--broadcast"]
    if args:
        cmd += ["--constructor-args"] + args
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=PROJECT, env=ENV)
    if r.returncode != 0:
        print(r.stdout[-2000:], r.stderr[-2000:])
        raise RuntimeError(f"forge create failed for {artifact}")
    m = re.search(r"Deployed to: (0x[0-9a-fA-F]{40})", r.stdout)
    if not m:
        print(r.stdout[-1500:])
        raise RuntimeError(f"no deployed address in forge output for {artifact}")
    return Web3.to_checksum_address(m.group(1))


def send(to, data=b"", value=0, gas=1_000_000):
    tx = {
        "to": Web3.to_checksum_address(to) if to else None,
        "data": data,
        "value": value,
        "gas": gas,
        "maxFeePerGas": 2_000_000_000,
        "maxPriorityFeePerGas": 1_000_000_000,
        "chainId": w3.eth.chain_id,
        "nonce": w3.eth.get_transaction_count(EOA),
    }
    signed = Account.sign_transaction(tx, EOA_KEY)
    h = w3.eth.send_raw_transaction(signed.raw_transaction)
    rc = w3.eth.wait_for_transaction_receipt(h, timeout=120)
    if rc["status"] != 1:
        try:
            w3.eth.call({"from": EOA, "to": Web3.to_checksum_address(to) if to else None,
                         "data": data, "gas": gas, "value": value})
        except Exception as e:
            print("SIMULATION:", str(e)[:400])
        raise AssertionError(f"tx failed: {h.hex()}")
    return rc


def pack128(lo, hi):
    return (int(lo) << 128) | int(hi)


OP_TUPLE = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"


def main():
    print("=== live e2e: hybrid PQ account on anvil ===")
    host_sign = "--host-sign" in sys.argv
    ser = None
    host_sk = None

    # 1. keys: device serial session (stays open) or host-generated
    if host_sign:
        print("[1/7] MODE --host-sign: NO device; ML-DSA-44 key generated on the host (ZKNox python)")
        sys.path.insert(0, os.path.join(PROJECT, "pyref"))
        from dilithium_py.dilithium.default_parameters import Dilithium2 as D
        mldsa_pk, host_sk = D.keygen()
        mldsa_pk, host_sk = bytes(mldsa_pk), bytes(host_sk)
        print(f"      host ML-DSA-44 pk: {len(mldsa_pk)} B")
    else:
        print("[1/7] opening serial session and fetching device keys ...")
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
        time.sleep(3)
        mldsa_pk, _ = fetch_keys(ser)
        print(f"      device ML-DSA-44 pk: {len(mldsa_pk)} B, head {mldsa_pk[:8].hex()}")

    # 2. encode the pk for setKey (same session's keys)
    print("[2/7] encoding pk for the verifier (prepare_pk.py) ...")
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

    # 3. deploy
    print("[3/7] deploying contracts ...")
    entry_point = forge_create("lib/account-abstraction/contracts/core/EntryPoint.sol:EntryPoint")
    verifier = forge_create("lib/ethdilithium/src/ZKNOX_dilithium.sol:ZKNOX_dilithium")
    impl = forge_create("src/HybridAccount.sol:HybridAccount", args=[entry_point, verifier])
    counter = forge_create("src/Counter.sol:Counter")
    print(f"      EntryPoint {entry_point}\n      verifier   {verifier}\n      account    {impl}\n      counter    {counter}")

    # 4. setKey + account proxy (owner = anvil #0, the classical hot key)
    print("[4/7] registering device key on-chain and creating the account ...")
    # SSTORE2.write deploys the pk storage child via CREATE from INSIDE the
    # verifier contract — its address derives from (verifier, verifier nonce).
    vnonce = w3.eth.get_transaction_count(verifier)
    rc = send(verifier, sel("setKey(bytes)") + abi_encode(["bytes"], [pk_tuple]), gas=5_000_000)
    import rlp
    pointer20 = Web3.keccak(rlp.encode([bytes.fromhex(verifier[2:].lower()), vnonce]))[12:]
    init = sel("initialize(address,bytes)") + abi_encode(["address", "bytes"], [EOA, pointer20])
    account = forge_create("lib/openzeppelin-contracts/contracts/proxy/ERC1967/ERC1967Proxy.sol:ERC1967Proxy",
                           args=[impl, "0x" + init.hex()])
    send(entry_point, sel("depositTo(address)") + abi_encode(["address"], [account]), value=10**17)
    print(f"      smart account: {account}")

    # 5. build the userOp and its hash; the DEVICE signs it
    print("[5/7] building userOp; device signs the userOpHash ...")
    call_data = sel("execute(address,uint256,bytes)") + abi_encode(
        ["address", "uint256", "bytes"], [counter, 0, sel("inc()")])
    op = (
        account,                                  # sender
        0,                                        # nonce
        b"",                                      # initCode
        call_data,
        pack128(20_000_000, 500_000).to_bytes(32, "big"),   # verificationGasLimit | callGasLimit
        100_000,                                  # preVerificationGas
        pack128(1_000_000_000, 2_000_000_000).to_bytes(32, "big"),  # maxPriority | maxFee
        b"",                                      # paymasterAndData
        b"",                                      # signature (excluded from hash)
    )
    data = sel(f"getUserOpHash({OP_TUPLE})") + abi_encode([OP_TUPLE], [op])
    user_op_hash = abi_decode(["bytes32"], w3.eth.call({"to": entry_point, "data": data}))[0]
    print(f"      userOpHash: {user_op_hash.hex()}")

    if host_sign:
        mldsa_sig = bytes(D.sign(host_sk, user_op_hash))
        print(f"      host ML-DSA sig: {len(mldsa_sig)} B")
    else:
        mldsa_sig, _, _ = device_sign(ser, user_op_hash, auto=True, timeout=30)
        print(f"      device ML-DSA sig: {len(mldsa_sig)} B")

    # 6. classical leg + submit through the EntryPoint
    print("[6/7] EOA signs the same hash; submitting handleOps ...")
    classical = Account.sign_message(encode_defunct(user_op_hash), EOA_KEY)
    csig = classical.r.to_bytes(32, "big") + classical.s.to_bytes(32, "big") + bytes([classical.v])
    signed_op = op[:8] + (csig + mldsa_sig,)
    handle = sel(f"handleOps({OP_TUPLE}[],address)") + abi_encode(
        [OP_TUPLE + "[]", "address"], [[signed_op], EOA])
    rc = send(entry_point, handle, gas=25_000_000)
    print(f"      tx {rc['transactionHash'].hex()} block {rc['blockNumber']} status {rc['status']}")

    # 7. verify + gas
    print("[7/7] checking the counter and the gas ...")
    cnt = int(w3.eth.call({"to": counter, "data": sel("count()")}).hex(), 16)
    gas_used = actual_gas_cost = None
    event_topic = Web3.keccak(text="UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)")
    for log in rc["logs"]:
        if log["address"] == Web3.to_checksum_address(entry_point) and log["topics"][0] == event_topic:
            _, ok, actual_gas_cost, actual_gas_used = abi_decode(
                ["uint256", "bool", "uint256", "uint256"], bytes(log["data"]))
            gas_used, actual_gas_cost = actual_gas_used, actual_gas_cost
            print(f"      UserOperationEvent: success={ok}")
    print()
    print("=== RESULT ===")
    print(f"counter.count() = {cnt}  (entry executed through ERC-4337)")
    print(f"actualGasUsed  = {gas_used}")
    print(f"actualGasCost  = {actual_gas_cost} wei")
    if ser:
        ser.close()
    return 0 if cnt == 1 else 1


if __name__ == "__main__":
    sys.exit(main())
