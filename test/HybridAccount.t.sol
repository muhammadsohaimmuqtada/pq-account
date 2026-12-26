// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {EntryPoint} from "@account-abstraction/contracts/core/EntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/contracts/interfaces/PackedUserOperation.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {HybridAccount} from "../src/HybridAccount.sol";
import {Counter} from "../src/Counter.sol";
import {ZKNOX_dilithium} from "ETHDILITHIUM/src/ZKNOX_dilithium.sol";
import {ISigVerifier} from "InterfaceVerifier/IVerifier.sol";

/// Hybrid 2-of-2 account tests: the ESP32 device's real ML-DSA-44 signature
/// is verified on-chain by the ZKNoxHQ verifier, together with a classical
/// secp256k1 signature, under ERC-4337 v0.7.
///
/// Artifacts come from env (see .env):
///   MLDSA_PK_TUPLE   - ABI-encoded (aHat, tr, t1) of the device key (prepare_pk.py)
///   MLDSA_SIG_FIXED  - device ML-DSA signature over keccak256("pq-hybrid-test-v1")
///   MLDSA_SIG_UOP    - device ML-DSA signature over the deterministic userOpHash
///                      (first run writes userop-hash.txt, then scripts/sign_uop.sh)
contract HybridAccountTest is Test {
    EntryPoint entryPoint;
    ZKNOX_dilithium verifier;
    HybridAccount account;
    Counter counter;

    uint256 constant OWNER_KEY = 0xA11CE;
    address owner;

    bytes32 constant FIXED_HASH = keccak256("pq-hybrid-test-v1");

    bytes pkTuple;
    bytes mldsaSigFixed;
    bytes mldsaSigUop;
    bytes pointer;

    function setUp() public {
        owner = vm.addr(OWNER_KEY);
        entryPoint = new EntryPoint();
        verifier = new ZKNOX_dilithium();
        HybridAccount impl = new HybridAccount(entryPoint, verifier);

        pkTuple = vm.envBytes("MLDSA_PK_TUPLE");
        mldsaSigFixed = vm.envOr("MLDSA_SIG_FIXED", bytes(""));
        mldsaSigUop = vm.envOr("MLDSA_SIG_UOP", bytes(""));

        pointer = verifier.setKey(pkTuple);
        account = HybridAccount(
            payable(
                address(
                    new ERC1967Proxy(
                        address(impl), abi.encodeCall(HybridAccount.initialize, (owner, pointer))
                    )
                )
            )
        );
        counter = new Counter();
        vm.deal(address(account), 2 ether);
        entryPoint.depositTo{value: 1 ether}(address(account));
    }

    function _pack128(uint128 lo, uint128 hi) internal pure returns (bytes32) {
        return bytes32((uint256(lo) << 128) | uint256(hi));
    }

    function _buildOp() internal view returns (PackedUserOperation memory) {
        bytes memory callData =
            abi.encodeWithSignature("execute(address,uint256,bytes)", address(counter), 0, abi.encodeCall(Counter.inc, ()));
        return PackedUserOperation({
            sender: address(account),
            nonce: 0,
            initCode: hex"",
            callData: callData,
            accountGasLimits: _pack128(20_000_000, 500_000),
            preVerificationGas: 100_000,
            gasFees: _pack128(1_000_000_000, 2_000_000_000),
            paymasterAndData: hex"",
            signature: hex""
        });
    }

    // ---------- verifier vs the device's real signature ----------

    function test_VerifierAcceptsDeviceSignature() public {
        uint256 g0 = gasleft();
        bytes4 sel = verifier.verify(pointer, FIXED_HASH, mldsaSigFixed);
        uint256 gasUsed = g0 - gasleft();
        assertEq(sel, ISigVerifier.verify.selector, "device ML-DSA signature must verify on-chain");
        emit log_named_uint("GAS ML-DSA verify() (device signature)", gasUsed);
    }

    function test_VerifierRejectsTamperedSignature() public {
        bytes memory tampered = mldsaSigFixed;
        tampered[1000] ^= 0x01;
        bytes4 sel = verifier.verify(pointer, FIXED_HASH, tampered);
        assertEq(sel, bytes4(0xFFFFFFFF), "tampered signature must fail");
    }

    // ---------- the 2-of-2 account policy ----------

    function test_ValidateUserOp_TwoOfTwo() public {
        PackedUserOperation memory op = _buildOp();
        bytes32 userOpHash = entryPoint.getUserOpHash(op);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_KEY, MessageHashUtils.toEthSignedMessageHash(userOpHash));
        op.signature = abi.encodePacked(r, s, v, mldsaSigUop);

        vm.prank(address(entryPoint));
        uint256 g0 = gasleft();
        uint256 vd = account.validateUserOp(op, userOpHash, 0);
        uint256 gasUsed = g0 - gasleft();
        assertEq(vd, 0, "both signatures valid -> success");
        emit log_named_uint("GAS validateUserOp (2-of-2 hybrid)", gasUsed);
    }

    function test_ValidateUserOp_ClassicalOnlyFails() public {
        PackedUserOperation memory op = _buildOp();
        bytes32 userOpHash = entryPoint.getUserOpHash(op);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_KEY, MessageHashUtils.toEthSignedMessageHash(userOpHash));
        op.signature = abi.encodePacked(r, s, v); // no PQ signature
        vm.prank(address(entryPoint));
        uint256 vd = account.validateUserOp(op, userOpHash, 0);
        assertEq(vd, 1, "classical alone must fail");
    }

    function test_ValidateUserOp_PQTamperedFails() public {
        // valid classical + tampered PQ -> rejected: one signature is never enough
        PackedUserOperation memory op = _buildOp();
        bytes32 userOpHash = entryPoint.getUserOpHash(op);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_KEY, MessageHashUtils.toEthSignedMessageHash(userOpHash));
        bytes memory tampered = mldsaSigUop;
        tampered[7] ^= 0x80;
        op.signature = abi.encodePacked(r, s, v, tampered);
        vm.prank(address(entryPoint));
        uint256 vd = account.validateUserOp(op, userOpHash, 0);
        assertEq(vd, 1, "tampered PQ signature must fail the 2-of-2 check");
    }

    // ---------- full ERC-4337 flow through the EntryPoint ----------

    function test_HandleOps_FullFlow() public {
        if (mldsaSigUop.length == 0) {
            PackedUserOperation memory op = _buildOp();
            bytes32 userOpHash = entryPoint.getUserOpHash(op);
            vm.writeFile("userop-hash.txt", vm.toString(userOpHash));
            emit log_string("wrote userop-hash.txt: sign it on the device (scripts/sign_uop.sh), set MLDSA_SIG_UOP in .env, re-run");
            return;
        }

        PackedUserOperation memory op = _buildOp();
        bytes32 userOpHash = entryPoint.getUserOpHash(op);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_KEY, MessageHashUtils.toEthSignedMessageHash(userOpHash));
        op.signature = abi.encodePacked(r, s, v, mldsaSigUop);

        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;

        vm.recordLogs();
        entryPoint.handleOps(ops, payable(owner));

        assertEq(counter.count(), 1, "counter incremented through the EntryPoint");

        Vm.Log[] memory logs = vm.getRecordedLogs();
        bytes32 eventSig =
            keccak256("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)");
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter == address(entryPoint) && logs[i].topics[0] == eventSig) {
                (uint256 nonce, bool success, uint256 actualGasCost, uint256 actualGasUsed) =
                    abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
                assertEq(nonce, 0, "unexpected user operation nonce");
                assertTrue(success, "EntryPoint reported user operation failure");
                emit log_named_uint("GAS handleOps actualGasUsed", actualGasUsed);
                emit log_named_uint("GAS handleOps actualGasCost (wei)", actualGasCost);
            }
        }
    }
}
