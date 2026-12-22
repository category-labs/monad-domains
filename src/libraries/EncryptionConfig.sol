// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

/// @notice How payloads sealed to a domain are encrypted.
enum EncryptionScheme {
    /// @dev HPKE (RFC 9180) in base mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and
    /// AES-128-GCM. The public key is a 32-byte X25519 public key.
    HPKE_X25519_HKDF_SHA256_AES_128_GCM,
    /// @dev HPKE in base mode with ML-KEM-768 (FIPS 203) as its KEM, HKDF-SHA256 and
    /// AES-128-GCM. The public key is a 1184-byte ML-KEM-768 encapsulation key.
    HPKE_ML_KEM_768_HKDF_SHA256_AES_128_GCM
}

/// @notice What a domain's transactions and the messages bound for it are sealed to. A domain's
/// key ID names one of its configs.
struct EncryptionConfig {
    EncryptionScheme scheme;
    /// @dev Encoded as `scheme` defines.
    bytes publicKey;
}

uint256 constant HPKE_X25519_PUB_KEY_LENGTH = 32;
uint256 constant HPKE_ML_KEM_768_PUB_KEY_LENGTH = 1184;

/// @notice Whether `config`'s public key has the length of its scheme's keys and, for
/// `HPKE_X25519_HKDF_SHA256_AES_128_GCM`, is not all zero, which is not a usable X25519 public key.
function hasValidPublicKey(EncryptionConfig calldata config) pure returns (bool) {
    if (config.scheme == EncryptionScheme.HPKE_ML_KEM_768_HKDF_SHA256_AES_128_GCM) {
        return config.publicKey.length == HPKE_ML_KEM_768_PUB_KEY_LENGTH;
    }
    return config.publicKey.length == HPKE_X25519_PUB_KEY_LENGTH && bytes32(config.publicKey) != 0;
}
