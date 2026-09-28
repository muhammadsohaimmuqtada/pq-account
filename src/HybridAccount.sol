// SPDX-License-Identifier: GPL-3.0-or-later AND MIT
pragma solidity 0.8.30;

import {SimpleAccount} from "@account-abstraction/contracts/samples/SimpleAccount.sol";
import {IEntryPoint} from "@account-abstraction/contracts/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/contracts/interfaces/PackedUserOperation.sol";
import {SIG_VALIDATION_SUCCESS, SIG_VALIDATION_FAILED} from "@account-abstraction/contracts/core/Helpers.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {ZKNOX_dilithium} from "ETHDILITHIUM/src/ZKNOX_dilithium.sol";

/// @title HybridAccount — a 2-of-2 post-quantum ERC-4337 account
/// @notice A user operation is valid ONLY if BOTH signatures verify over the
///         same userOpHash:
///           1. the classical secp256k1 signature of the hot key (ecrecover
///              precompile, ~3k gas), and
///           2. the ML-DSA-44 (FIPS 204) signature produced on the ESP32
///              signer device, verified by the audited ZKNoxHQ verifier.
///         Stealing the classical key (even with a quantum computer) is not
///         enough without the device; the device alone is not enough without
///         the classical key.
contract HybridAccount is SimpleAccount {
    bytes4 private constant _VERIFY_SELECTOR = bytes4(keccak256("verify(bytes,bytes32,bytes)"));
    uint256 private constant ECDSA_SIG_LEN = 65;
    uint256 private constant MLDSA_SIG_LEN = 2420;

    /// @notice Audited ML-DSA verifier (ZKNoxHQ ETHDILITHIUM, MIT).
    ZKNOX_dilithium public immutable dilithiumVerifier;

    /// @notice SSTORE2 pointer (from dilithiumVerifier.setKey) holding the
    ///         ABI-encoded (aHat, tr, t1) form of the device's ML-DSA-44 key.
    bytes public publicKeyPointer;

    constructor(IEntryPoint anEntryPoint, ZKNOX_dilithium _verifier) SimpleAccount(anEntryPoint) {
        dilithiumVerifier = _verifier;
    }

    /// @notice Initialize with the classical owner (hot key) and the device's
    ///         ML-DSA public key pointer. Same idea as SimpleAccount.initialize,
    ///         extended with the PQ factor.
    function initialize(address anOwner, bytes calldata pkPointer) external initializer {
        owner = anOwner;
        publicKeyPointer = pkPointer;
        emit SimpleAccountInitialized(entryPoint(), owner);
    }

    /// @inheritdoc SimpleAccount
    function _validateSignature(PackedUserOperation calldata userOp, bytes32 userOpHash)
        internal
        view
        override
        returns (uint256 validationData)
    {
        if (userOp.signature.length != ECDSA_SIG_LEN + MLDSA_SIG_LEN) {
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

        // Leg 2: ML-DSA-44 — cold PQ key on the ESP32 signer. The verifier
        // hashes mu = H(tr || 0x00 0x00 || userOpHash) per FIPS 204 pure mode;
        // the device signed the same 32-byte userOpHash.
        try dilithiumVerifier.verify(publicKeyPointer, userOpHash, userOp.signature[ECDSA_SIG_LEN:]) returns (
            bytes4 result
        ) {
            if (result != _VERIFY_SELECTOR) {
                return SIG_VALIDATION_FAILED;
            }
        } catch {
            return SIG_VALIDATION_FAILED;
        }

        return SIG_VALIDATION_SUCCESS;
    }
}
