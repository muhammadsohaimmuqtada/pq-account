// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {SP1Verifier} from "sp1-verifier/v6.1.0/SP1VerifierGroth16.sol";

/// The real end-to-end crypto leg: the actual SP1 proof produced for the
/// ESP32 device's ML-DSA-44 signature, verified by the REAL Succinct verifier
/// (v6.1.0 groth16 — the same contract code deployed on Sepolia at
/// 0xb69f2584CBcFf99a58C4e7002E8b89Af54a6f4e2). This measures the on-chain
/// cost of the zk leg directly — the second number of the direct-vs-zk table.
///
/// Drop the proving artifacts into test/fixtures/ first:
///   proof_calldata.hex, public_values.hex, vkey.txt  (from pq-zk/artifacts/)
contract ZkProofRealTest is Test {
    function test_RealProof_VerifiesOnchain() public {
        if (!vm.exists("test/fixtures/proof_calldata.hex")) {
            emit log_string(
                "SKIP: add pq-zk/artifacts/{proof_calldata.hex,public_values.hex,vkey.txt} into test/fixtures/ first"
            );
            return;
        }

        bytes memory proof = vm.parseBytes(string.concat("0x", vm.readFile("test/fixtures/proof_calldata.hex")));
        bytes memory publicValues = vm.parseBytes(string.concat("0x", vm.readFile("test/fixtures/public_values.hex")));
        bytes32 vkey = vm.parseBytes32(vm.readFile("test/fixtures/vkey.txt"));
        emit log_named_uint("proof bytes", proof.length);
        emit log_named_uint("public values bytes", publicValues.length);

        SP1Verifier verifier = new SP1Verifier();
        assertEq(verifier.VERSION(), "v6.1.0", "verifier circuit version");

        uint256 g0 = gasleft();
        verifier.verifyProof(vkey, publicValues, proof);
        emit log_named_uint("GAS SP1 verifyProof (groth16, real proof)", g0 - gasleft());

        // Binding sanity: the proof commits to ok=true and THE device key.
        (bool ok, bytes32 userOpHash, bytes memory pk) = abi.decode(publicValues, (bool, bytes32, bytes));
        assertTrue(ok, "guest must report a valid signature");
        assertEq(pk.length, 1312, "ML-DSA-44 pk length");
        assertEq(keccak256(pk), keccak256(vm.readFileBinary("test/fixtures/pk.bin")), "proof pk == device pk");
        emit log_named_uint("proof userOpHash (top byte)", uint256(userOpHash) >> 248);
    }
}
