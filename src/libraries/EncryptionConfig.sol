// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

/// @notice How payloads sealed to a domain are encrypted.
enum EncryptionScheme {
    /// @dev HPKE (RFC 9180) in base mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and
    /// AES-128-GCM. The public key is a 32-byte X25519 public key.
    HPKE_X25519_HKDF_SHA256_AES_128_GCM
}

/// @notice What a domain's transactions and the messages bound for it are sealed to. A domain's
/// key ID names one of its configs.
struct EncryptionConfig {
    EncryptionScheme scheme;
    /// @dev Encoded as `scheme` defines.
    bytes publicKey;
}

uint256 constant HPKE_X25519_PUB_KEY_LENGTH = 32;

/// @notice Whether `config`'s public key is one of its scheme.
function hasValidPublicKey(EncryptionConfig calldata config) pure returns (bool) {
    // `HPKE_X25519_HKDF_SHA256_AES_128_GCM` is the only scheme. All zero is not a usable X25519
    // public key.
    return config.publicKey.length == HPKE_X25519_PUB_KEY_LENGTH && bytes32(config.publicKey) != 0;
}
