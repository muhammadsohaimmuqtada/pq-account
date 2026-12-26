#!/usr/bin/env python3
"""Encode a raw 1312-byte ML-DSA-44 (NIST) public key for the ZKNoxHQ
Solidity verifier's setKey(): parses rho||t1, expands the A matrix (SHAKE128),
computes tr = SHAKE256(pk, 64), NTT-scales t1, applies the compact 8-coeffs-
per-uint256 packing, and ABI-encodes (aHat, tr, t1) exactly like ETHDILITHIUM's
pythonref/prepare_pk_for_deployment.py.

usage: prepare_pk.py <raw_pk_file>   -> prints the hex for MLDSA_PK_TUPLE
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "pyref"))

from eth_abi import encode
from dilithium_py.dilithium.default_parameters import Dilithium2 as D
from dilithium_py.shake.shake_wrapper import shake128, shake256


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    with open(sys.argv[1], "rb") as pk_file:
        pk = pk_file.read()
    assert len(pk) == 1312, f"expected 1312-byte ML-DSA-44 pk, got {len(pk)}"

    rho, t1 = D._unpack_pk(pk)
    A_hat = D._expand_matrix_from_seed(rho, _xof=shake128)
    tr = D._h(pk, 64, _xof=shake256)
    t1 = t1.scale(1 << D.d).to_ntt()

    A_hat_compact = A_hat.compact_256(32)
    t1_compact_raw = t1.compact_256(32)
    t1_compact = [row[0] for row in t1_compact_raw]

    A_hat_stringified = [[[int(v) for v in col] for col in row] for row in A_hat_compact]
    t1_stringified = [[int(v) for v in row] for row in t1_compact]

    a_hat_encoded = encode(["uint256[][][]"], [A_hat_stringified])
    t1_encoded = encode(["uint256[][]"], [t1_stringified])
    data = encode(["bytes", "bytes", "bytes"], [a_hat_encoded, bytes(tr), t1_encoded])
    print(data.hex())


if __name__ == "__main__":
    main()
