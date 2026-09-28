// SPDX-License-Identifier: GPL-3.0-or-later AND MIT
pragma solidity 0.8.30;

import {SimpleAccount} from "@account-abstraction/contracts/samples/SimpleAccount.sol";
import {IEntryPoint} from "@account-abstraction/contracts/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/contracts/interfaces/PackedUserOperation.sol";
import {SIG_VALIDATION_SUCCESS, SIG_VALIDATION_FAILED} from "@account-abstraction/contracts/core/Helpers.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {ISP1Verifier} from "sp1-verifier/ISP1Verifier.sol";

/// @title HybridAccountZK — 2-of-2 post-quantum ERC-4337 account, zk-proven PQ leg
/// @notice Same 2-of-2 policy as HybridAccount, but the ML-DSA-44 leg is NOT
///         verified by in-Solidity lattice math (~8.34M gas measured). Instead
///         the ESP32 device's signature is verified inside an SP1 zkVM off-chain
///         and the resulting SNARK proof is verified on-chain by Succinct's
///         SP1Verifier — a fixed-size Groth16 check regardless of the proven
///         program.
///         userOp.signature layout:
///           secp256k1(65) || SP1 proofBytes || ABI-encoded public values
///         where the public values are the guest's committed
///         (bool ok, bytes32 userOpHash, bytes pk). The account checks that the
///         proof verifies under THIS program vkey and that the committed values
///         are (true, THIS userOpHash, THE registered device key).
contract HybridAccountZK is SimpleAccount {
    uint256 private constant ECDSA_SIG_LEN = 65;
    /// @dev ABI-encoded (bool, bytes32, bytes) with a 1312-byte ML-DSA-44 pk:
    ///      3 head words + 1 length word + 41 data words = 1440 bytes.
    uint256 private constant PUBLIC_VALUES_LEN = 1440;

    /// @notice Succinct's SP1Verifier for circuit v6.1.0 (groth16) — deployed
    ///         on Sepolia at 0xb69f2584CBcFf99a58C4e7002E8b89Af54a6f4e2.
    ISP1Verifier public immutable sp1Verifier;

    /// @notice The guest program's verification key — binds the proof to OUR program.
    bytes32 public immutable programVKey;

    /// @notice The device's raw ML-DSA-44 public key (1312 B).
    bytes public devicePk;

    constructor(IEntryPoint anEntryPoint, ISP1Verifier _verifier, bytes32 _vkey) SimpleAccount(anEntryPoint) {
        sp1Verifier = _verifier;
        programVKey = _vkey;
    }

    /// @notice Initialize with the classical owner (hot key) and the device's
    ///         raw ML-DSA public key.
    function initialize(address anOwner, bytes calldata pk) external initializer {
        require(pk.length == 1312, "pk: wrong length");
        owner = anOwner;
        devicePk = pk;
        emit SimpleAccountInitialized(entryPoint(), owner);
    }

    /// @inheritdoc SimpleAccount
    function _validateSignature(PackedUserOperation calldata userOp, bytes32 userOpHash)
        internal
        view
        override
        returns (uint256 validationData)
    {
        if (userOp.signature.length < ECDSA_SIG_LEN + PUBLIC_VALUES_LEN) {
            return SIG_VALIDATION_FAILED;
        }

        // Leg 1: classical secp256k1 — hot key, ecrecover precompile.
        // v0.7 convention: signature is over the EIP-191 wrapped userOpHash.
        bytes32 r;
        bytes32 s;
        uint8 v;
        bytes calldata csig = userOp.signature;
        assembly {
            r := calldataload(csig.offset)
            s := calldataload(add(csig.offset, 32))
            v := byte(0, calldataload(add(csig.offset, 64)))
        }
        if (ecrecover(MessageHashUtils.toEthSignedMessageHash(userOpHash), v, r, s) != owner) {
            return SIG_VALIDATION_FAILED;
        }

        // Leg 2: PQ — verified off-chain in the SP1 zkVM; the SNARK proof rides
        // in the signature. verifyProof reverts on any invalid proof.
        bytes calldata proofBytes = csig[ECDSA_SIG_LEN:csig.length - PUBLIC_VALUES_LEN];
        bytes calldata publicValues = csig[csig.length - PUBLIC_VALUES_LEN:];
        try sp1Verifier.verifyProof(programVKey, publicValues, proofBytes) {
            // Proof valid — now bind it to THIS userOpHash and THIS device key.
        } catch {
            return SIG_VALIDATION_FAILED;
        }

        bytes memory pvCopy = publicValues;
        (bool ok, bytes32 pvUserOpHash, bytes memory pvPk) = abi.decode(pvCopy, (bool, bytes32, bytes));
        if (!ok || pvUserOpHash != userOpHash || keccak256(pvPk) != keccak256(devicePk)) {
            return SIG_VALIDATION_FAILED;
        }

        return SIG_VALIDATION_SUCCESS;
    }
}
