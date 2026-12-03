// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

/// @dev A domain's config word in its input queue:
/// `zero(184) | maxUnattestedPeriods(8) | checkpointInterval(64)`; zero for an unregistered
/// domain.
type QueueConfig is uint256;

using QueueConfigLib for QueueConfig global;

// Each narrowing cast below picks one field out of the word.
// forge-lint: disable-next-item(unsafe-typecast)
library QueueConfigLib {
    function pack(uint8 maxPeriods, uint64 interval) internal pure returns (QueueConfig) {
        return QueueConfig.wrap((uint256(maxPeriods) << 64) | interval);
    }

    function isRegistered(QueueConfig config) internal pure returns (bool) {
        return QueueConfig.unwrap(config) != 0;
    }

    function checkpointInterval(QueueConfig config) internal pure returns (uint64) {
        return uint64(QueueConfig.unwrap(config));
    }

    function maxUnattestedPeriods(QueueConfig config) internal pure returns (uint8) {
        return uint8(QueueConfig.unwrap(config) >> 64);
    }
}
