import { concat, isHex, keccak256, type Hex } from "viem";

/**
 * Canonical merkle tree construction for message anchors, byte-identical to
 * `MerkleTreeLib.sol`: sorted-pair keccak256 (OpenZeppelin `MerkleProof`-compatible)
 * over the raw message hashes as leaves, with an odd node promoted unchanged to the
 * next level. A single leaf is its own root.
 */

function checkedHash(value: unknown, name: string): Hex {
  if (!isHex(value) || value.length !== 66) throw new Error(`merkle: ${name} must be a 32-byte hex string`);
  return value;
}

function checkedLeaves(leaves: readonly Hex[]): Hex[] {
  return Array.from(leaves, (leaf, i) => checkedHash(leaf, `leaf ${i}`));
}

/** Sorted-pair hash: `keccak256(min ‖ max)`. */
function hashPair(a: Hex, b: Hex): Hex {
  const [lo, hi] = a.toLowerCase() < b.toLowerCase() ? [a, b] : [b, a];
  return keccak256(concat([lo, hi]));
}

function nextLayer(layer: Hex[]): Hex[] {
  const next: Hex[] = [];
  const nodes = layer.values();
  for (const left of nodes) {
    const right = nodes.next();
    next.push(right.done ? left : hashPair(left, right.value));
  }
  return next;
}

/** Computes the root over `leaves` (the anchor value the protocol records). */
export function root(leaves: readonly Hex[]): Hex {
  let layer = checkedLeaves(leaves);
  while (layer.length > 1) layer = nextLayer(layer);
  const [hash] = layer;
  if (hash === undefined) throw new Error("merkle: empty leaves");
  return hash;
}

/** Generates the merkle path for `leaves[index]`, verifiable on-chain with OZ `MerkleProof`. */
export function getProof(leaves: readonly Hex[], index: number): Hex[] {
  if (index < 0 || index >= leaves.length) throw new Error("merkle: index out of bounds");
  const proof: Hex[] = [];
  let layer = checkedLeaves(leaves);
  while (layer.length > 1) {
    const sibling = layer[index ^ 1];
    if (sibling !== undefined) proof.push(sibling);
    // A promoted odd node keeps its position (last, even index) and moves to
    // index/2 in the next layer, same as a hashed pair.
    index = Math.floor(index / 2);
    layer = nextLayer(layer);
  }
  return proof;
}

/** Mirrors OpenZeppelin `MerkleProof.verify` (sorted-pair processProof). */
export function verify(proof: readonly Hex[], expectedRoot: Hex, leaf: Hex): boolean {
  checkedHash(expectedRoot, "root");
  let computed = checkedHash(leaf, "leaf");
  for (const [i, sibling] of proof.entries()) {
    computed = hashPair(computed, checkedHash(sibling, `proof element ${i}`));
  }
  return computed.toLowerCase() === expectedRoot.toLowerCase();
}
