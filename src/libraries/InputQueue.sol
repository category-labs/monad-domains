// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.27;

import {IDomainHub} from "../interfaces/IDomain.sol";

/// @notice A domain's input queue in the hub's storage: the inputs its latest attested
/// checkpoint does not cover yet.
///
/// Each domain owns one region, starting on a MIP-8 page boundary (128 slots per page). Fields
/// are listed from the high bits to the low bits, with sizes in bits:
///
///   base            `keccak256(abi.encode(domainChainId, "monad.domains.input-queue"))`, low 7
///                   bits cleared
///   base + 0        latest block: `gasSold(64) | inputWords(64) | l1BlockNumber(64) | domainBlockNumber(64)`
///   base + 1        queue state: `messageCount(64) | firstPeriod(64) | tail(64) | head(64)`
///   base + 2        config: `zero(152) | latestEncryptionKeyId(32) | maxUnattestedPeriods(8) |
///                   checkpointInterval(64)`
///   base + 3..52    checkpoint table: `zero(128) | period(64) | position(64)`, the item of
///                   period `p` at `base + 3 + p % 50`
///   base + 53..127  unused
///   base + 128..    data ring of `CAPACITY` words, word `i` at `base + 128 + i % CAPACITY`
///
/// `head` and `tail` count the words ever written and released. The ring holds entries back
/// to back. A block entry of two words opens every domain block, and that block's inputs
/// follow it, each a header word followed by its payload in chunks:
///
///   block header    `kind(8) | l1BlockNumber(64) | l1Timestamp(64) | domainBlockNumber(64) |
///                   slotNumber(56)`, then the word `prevrandao(256)`; `slotNumber` is zero
///                   if the L1 block has none
///   input header    `kind(8) | payloadLength(32) | zero(128) | fee(88)`
///   chunk           `0x01(8) | payload(248)`: 31 payload bytes, the last chunk zero-padded
///
/// Payload of each input kind, with sizes in bytes:
///
///   transaction        `rlpTx`
///   message            `sourceChainId(8) | from(20) | to(20) | nonce(8) | data`
///   encrypted message  `sourceChainId(8) | sourceNonce(8) | nonce(8) | ciphertext`
///
/// `rlpTx` and `ciphertext` are both sealed to the domain: `keyId(4) | enc | ct`, where
/// `keyId` names one of the domain's encryption keys at the hub.
///
/// No word written to the ring is zero unless `prevrandao` is, so once it has been lapped a
/// write only replaces a nonzero word and pays no state growth.
library InputQueue {
    /// @dev Words of the data ring.
    uint256 internal constant CAPACITY = 1 << 17;
    /// @dev Payload bytes per chunk word.
    uint256 internal constant CHUNK = 31;
    /// @dev Slots of the checkpoint table: the most periods a domain may leave unattested.
    uint8 internal constant MAX_PERIODS = 50;

    /// @dev Entry kinds.
    uint8 internal constant TRANSACTION = 1;
    uint8 internal constant MESSAGE = 2;
    uint8 internal constant ENCRYPTED_MESSAGE = 3;
    uint8 internal constant BLOCK = 4;

    /// @dev Words of the first page.
    uint256 private constant LATEST = 0;
    uint256 internal constant STATE = 1;
    uint256 private constant CONFIG = 2;
    uint256 private constant TABLE = 3;
    uint256 private constant DATA = 128;

    uint256 private constant CHUNK_TAG = 1 << 248;

    /// @dev The queue state word.
    struct State {
        uint64 head;
        uint64 tail;
        uint64 firstPeriod;
        uint64 messageCount;
    }

    /// @notice First slot of `domainChainId`'s queue.
    function base(uint64 domainChainId) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(domainChainId, "monad.domains.input-queue"))) & ~uint256(0x7f);
    }

    function load(uint256 queue, uint256 word) private view returns (uint256 value) {
        assembly ("memory-safe") {
            value := sload(add(queue, word))
        }
    }

    function store(uint256 queue, uint256 word, uint256 value) private {
        assembly ("memory-safe") {
            sstore(add(queue, word), value)
        }
    }

    function loadLatest(uint256 queue) internal view returns (uint256) {
        return load(queue, LATEST);
    }

    function storeLatest(uint256 queue, uint256 latest) internal {
        store(queue, LATEST, latest);
    }

    /// @dev Latest block word of `domainBlock`, opened in L1 block `l1Block` with zero usage.
    function openLatest(uint64 l1Block, uint64 domainBlock) internal pure returns (uint256) {
        return (uint256(l1Block) << 64) | domainBlock;
    }

    /// @dev `latest` with its block usage counts set to `gasSold` and `blockInputWords`.
    function withUsage(uint256 latest, uint64 gasSold, uint64 blockInputWords) internal pure returns (uint256) {
        // forge-lint: disable-next-line(unsafe-typecast)
        return (uint256(gasSold) << 192) | (uint256(blockInputWords) << 128) | uint128(latest);
    }

    function latestGasSold(uint256 latest) internal pure returns (uint64) {
        // forge-lint: disable-next-line(unsafe-typecast)
        return uint64(latest >> 192);
    }

    function latestInputWords(uint256 latest) internal pure returns (uint64) {
        // forge-lint: disable-next-line(unsafe-typecast)
        return uint64(latest >> 128);
    }

    function latestL1Block(uint256 latest) internal pure returns (uint64) {
        // forge-lint: disable-next-line(unsafe-typecast)
        return uint64(latest >> 64);
    }

    function latestDomainBlock(uint256 latest) internal pure returns (uint64) {
        // forge-lint: disable-next-line(unsafe-typecast)
        return uint64(latest);
    }

    function loadConfig(uint256 queue) internal view returns (uint256) {
        return load(queue, CONFIG);
    }

    function storeConfig(
        uint256 queue,
        uint64 checkpointInterval,
        uint8 maxUnattestedPeriods,
        uint32 latestKeyId
    ) internal returns (uint256 config) {
        config = (uint256(latestKeyId) << 72) | (uint256(maxUnattestedPeriods) << 64) | checkpointInterval;
        store(queue, CONFIG, config);
    }

    /// @dev Id of the domain's latest encryption key: every ciphertext sealed to the domain
    /// names a key from 1 up to it.
    function latestEncryptionKeyId(uint256 config) internal pure returns (uint32) {
        // forge-lint: disable-next-line(unsafe-typecast)
        return uint32(config >> 72);
    }

    function unpackConfig(uint256 config)
        internal
        pure
        returns (uint64 checkpointInterval, uint8 maxUnattestedPeriods)
    {
        // forge-lint: disable-next-line(unsafe-typecast)
        checkpointInterval = uint64(config);
        // forge-lint: disable-next-line(unsafe-typecast)
        maxUnattestedPeriods = uint8(config >> 64);
    }

    function loadState(uint256 queue) internal view returns (State memory state) {
        uint256 word = load(queue, STATE);
        state.head = uint64(word);
        state.tail = uint64(word >> 64);
        state.firstPeriod = uint64(word >> 128);
        state.messageCount = uint64(word >> 192);
    }

    function storeState(uint256 queue, State memory state) internal {
        store(
            queue,
            STATE,
            (uint256(state.messageCount) << 192) | (uint256(state.firstPeriod) << 128) | (uint256(state.tail) << 64)
                | state.head
        );
    }

    /// @dev Header of the block entry that opens `domainBlockNumber` in the current L1 block.
    function blockHeader(uint64 domainBlockNumber, uint56 slotNumber) internal view returns (uint256) {
        return (uint256(BLOCK) << 248) | (uint256(uint64(block.number)) << 184)
            | (uint256(uint64(block.timestamp)) << 120) | (uint256(domainBlockNumber) << 56) | slotNumber;
    }

    /// @dev Header of an input. `fee` must fit in 88 bits.
    function inputHeader(uint8 kind, uint256 fee) internal pure returns (uint256) {
        return (uint256(kind) << 248) | fee;
    }

    /// @dev Records that `period`'s entries start at `head`. Reverts if `period` is
    /// `maxUnattestedPeriods` or more past the oldest unattested one.
    function openPeriod(uint256 queue, State memory state, uint64 period, uint8 maxUnattestedPeriods) internal {
        if (state.head == state.tail) {
            state.firstPeriod = period;
        } else {
            require(
                period - state.firstPeriod < maxUnattestedPeriods,
                IDomainHub.TooManyUnattestedPeriods(period, state.firstPeriod, maxUnattestedPeriods)
            );
        }
        store(queue, TABLE + period % MAX_PERIODS, (uint256(period) << 64) | state.head);
    }

    /// @dev Ring words of an input with `length` payload bytes: its header and chunks.
    function inputWords(uint256 length) internal pure returns (uint256) {
        return 1 + (length + CHUNK - 1) / CHUNK;
    }

    /// @dev Appends a block entry: `header`, then `prevrandao`.
    function pushBlock(uint256 queue, State memory state, uint256 header, uint256 prevrandao) internal {
        uint256 head = state.head;
        uint256 available = CAPACITY - (head - state.tail);
        require(available >= 2, IDomainHub.InputQueueFull(2, available));
        store(queue, DATA + head % CAPACITY, header);
        store(queue, DATA + (head + 1) % CAPACITY, prevrandao);
        state.head = uint64(head + 2);
    }

    /// @dev Appends an entry: `header` with the payload's length, then the payload in chunks.
    function push(uint256 queue, State memory state, uint256 header, bytes memory payload) internal {
        uint256 length = payload.length;
        uint256 chunks = (length + CHUNK - 1) / CHUNK;
        uint256 head = state.head;
        uint256 needed = chunks + 1;
        uint256 available = CAPACITY - (head - state.tail);
        require(needed <= available, IDomainHub.InputQueueFull(needed, available));
        // The check above keeps `length` within its 32 bits.
        header |= length << 216;

        // Example for a 33-byte payload (b0..b32):
        //   Header slot          [ header ]
        //   First 32-byte read   [ b0 ... b30 | b31 ]
        //   First chunk slot     [ 0x01 | b0 ... b30 ]
        //   Final chunk slot     [ 0x01 | b31 b32 | 29 zero bytes ]
        //
        // The loop reads 32 bytes at a time while at least 32 remain. The final chunk may have
        // fewer, so copying its 1 to 31 bytes into zeroed memory avoids reading past the payload.
        //
        // `head` is a uint64 and the entry fits in `CAPACITY` slots, so this math cannot overflow.
        unchecked {
            uint256 ring = queue + DATA;
            store(ring, head % CAPACITY, header);
            ++head;

            uint256 offset;
            while (offset + CHUNK < length) {
                uint256 word;
                assembly ("memory-safe") {
                    word := mload(add(add(payload, 32), offset))
                }
                store(ring, head % CAPACITY, CHUNK_TAG | (word >> 8));
                offset += CHUNK;
                ++head;
            }
            if (offset < length) {
                store(ring, head % CAPACITY, _lastChunk(payload, offset));
                ++head;
            }
            state.head = uint64(head);
        }
    }

    /// @dev Builds the final chunk at memory 0: `0x01`, the last 1 to 31 bytes, then zero bytes.
    function _lastChunk(bytes memory payload, uint256 offset) private pure returns (uint256 word) {
        uint256 remaining = payload.length - offset;
        assembly ("memory-safe") {
            mstore(0, CHUNK_TAG)
            mcopy(1, add(add(payload, 32), offset), remaining)
            word := mload(0)
        }
    }

    /// @notice Releases every entry of the periods up to `period`. `latestPeriod` is the
    /// period of the latest domain block.
    function release(uint256 queue, uint64 period, uint64 latestPeriod) internal {
        State memory state = loadState(queue);
        if (state.head == state.tail || period < state.firstPeriod) return;
        state.tail = state.head;
        // At most `MAX_PERIODS - 1` steps: the live periods span fewer than `MAX_PERIODS`.
        for (uint64 p = period + 1; p <= latestPeriod; p++) {
            uint256 item = load(queue, TABLE + p % MAX_PERIODS);
            if (item >> 64 == p) {
                state.tail = uint64(item);
                state.firstPeriod = p;
                break;
            }
        }
        storeState(queue, state);
    }

    /// @notice Pays ahead for the state growth of data words `[from, from + count)`: writes a
    /// filler into each one no entry has reached yet, so the first entries to reach them only
    /// replace a nonzero word.
    function prime(uint256 queue, uint256 from, uint256 count) internal {
        require(from <= CAPACITY && count <= CAPACITY - from, IDomainHub.InputQueueBadIndex(CAPACITY));
        uint256 head = uint64(load(queue, STATE));
        if (from < head) {
            uint256 written = head - from;
            if (written >= count) return;
            from = head;
            count -= written;
        }
        assembly ("memory-safe") {
            let slot := add(add(queue, DATA), from)
            for { let end := add(slot, count) } lt(slot, end) { slot := add(slot, 1) } {
                if iszero(sload(slot)) { sstore(slot, 1) }
            }
        }
    }
}
