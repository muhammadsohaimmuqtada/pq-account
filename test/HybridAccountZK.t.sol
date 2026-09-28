// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {EntryPoint} from "@account-abstraction/contracts/core/EntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/contracts/interfaces/PackedUserOperation.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {HybridAccountZK} from "../src/HybridAccountZK.sol";
import {ISP1Verifier} from "sp1-verifier/ISP1Verifier.sol";
import {Counter} from "../src/Counter.sol";

/// HybridAccountZK plumbing tests: the PQ leg rides in userOp.signature as
/// (SP1 proofBytes || ABI-encoded public values) and is checked by a mock
/// SP1 verifier. The real-proof end-to-end (Succinct's SP1VerifierGroth16 +
/// the codespace proof) runs once the proof artifacts land.
contract MockSP1Verifier is ISP1Verifier {
    bool public verdict = true;

    function setVerdict(bool v) external {
        verdict = v;
    }

    function verifyProof(bytes32, bytes calldata, bytes calldata) external view {
        require(verdict, "mock: invalid proof");
    }
}

contract HybridAccountZKTest is Test {
    EntryPoint entryPoint;
    MockSP1Verifier sp1;
    HybridAccountZK account;
    Counter counter;

    uint256 constant OWNER_KEY = 0xA11CE;
    address owner;
    bytes32 constant FAKE_VKEY = bytes32(uint256(0x1234));

    bytes devicePk;

    function setUp() public {
        owner = vm.addr(OWNER_KEY);
        entryPoint = new EntryPoint();
        sp1 = new MockSP1Verifier();
        devicePk = vm.readFileBinary("test/fixtures/pk.bin");

        HybridAccountZK impl = new HybridAccountZK(entryPoint, sp1, FAKE_VKEY);
        account = HybridAccountZK(
            payable(
                address(
                    new ERC1967Proxy(address(impl), abi.encodeCall(HybridAccountZK.initialize, (owner, devicePk)))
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

    /// 32-byte stand-in proof + ABI-encoded (ok, userOpHash, device pk)
    function _zkPayload(bytes32 uopHash, bool ok, bytes memory pk) internal pure returns (bytes memory) {
        return abi.encodePacked(hex"beefcafe", abi.encode(ok, uopHash, pk));
    }

    function _signedOp(bytes32 userOpHash, bytes memory zkPayload)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        op = _buildOp();
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_KEY, MessageHashUtils.toEthSignedMessageHash(userOpHash));
        op.signature = abi.encodePacked(r, s, v, zkPayload);
    }

    // ---------- the 2-of-2 policy with the zk leg ----------

    function test_ValidateUserOp_ZkLeg() public {
        PackedUserOperation memory op = _buildOp();
        bytes32 userOpHash = entryPoint.getUserOpHash(op);
        op = _signedOp(userOpHash, _zkPayload(userOpHash, true, devicePk));

        vm.prank(address(entryPoint));
        uint256 g0 = gasleft();
        uint256 vd = account.validateUserOp(op, userOpHash, 0);
        uint256 gasUsed = g0 - gasleft();
        assertEq(vd, 0, "proof + binding checks -> success");
        emit log_named_uint("GAS validateUserOp (zk plumbing, mock verifier)", gasUsed);
    }

    function test_ValidateUserOp_WrongHashRejected() public {
        PackedUserOperation memory op = _buildOp();
        bytes32 userOpHash = entryPoint.getUserOpHash(op);
        op = _signedOp(userOpHash, _zkPayload(bytes32(uint256(0xdead)), true, devicePk));

        vm.prank(address(entryPoint));
        uint256 vd = account.validateUserOp(op, userOpHash, 0);
        assertEq(vd, 1, "public values bound to a different userOpHash must fail");
    }

    function test_ValidateUserOp_WrongPkRejected() public {
        PackedUserOperation memory op = _buildOp();
        bytes32 userOpHash = entryPoint.getUserOpHash(op);
        bytes memory otherPk = devicePk;
        otherPk[0] ^= 0x01;
        op = _signedOp(userOpHash, _zkPayload(userOpHash, true, otherPk));

        vm.prank(address(entryPoint));
        uint256 vd = account.validateUserOp(op, userOpHash, 0);
        assertEq(vd, 1, "public values naming a different device key must fail");
    }

    function test_ValidateUserOp_FalseVerdictRejected() public {
        PackedUserOperation memory op = _buildOp();
        bytes32 userOpHash = entryPoint.getUserOpHash(op);
        op = _signedOp(userOpHash, _zkPayload(userOpHash, false, devicePk));

        vm.prank(address(entryPoint));
        uint256 vd = account.validateUserOp(op, userOpHash, 0);
        assertEq(vd, 1, "ok=false must fail");
    }

    function test_ValidateUserOp_BadProofRejected() public {
        sp1.setVerdict(false);
        PackedUserOperation memory op = _buildOp();
        bytes32 userOpHash = entryPoint.getUserOpHash(op);
        op = _signedOp(userOpHash, _zkPayload(userOpHash, true, devicePk));

        vm.prank(address(entryPoint));
        uint256 vd = account.validateUserOp(op, userOpHash, 0);
        assertEq(vd, 1, "an invalid proof must fail the 2-of-2 check");
    }
}
