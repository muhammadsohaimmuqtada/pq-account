// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {ISP1Verifier} from "sp1-verifier/ISP1Verifier.sol";

/// @title GasMeter — measures the on-chain cost of SP1 proof verification.
/// @notice The zk leg of the direct-vs-zk table: the gas Succinct's deployed
///         SP1Verifier charges to verify one proof, measured in a live call.
contract GasMeter {
    event Verified(address indexed verifier, uint256 gasUsed);

    function measure(address verifier, bytes32 vkey, bytes calldata publicValues, bytes calldata proof) external {
        uint256 g0 = gasleft();
        ISP1Verifier(verifier).verifyProof(vkey, publicValues, proof);
        emit Verified(verifier, g0 - gasleft());
    }
}
