// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "./TestBase.sol";
import "../contracts/GaldrionShieldVault.sol";

/// @notice Pure-Solidity deterministic WOTS+ (w = 16, 67 chains) Merkle Tree generator & signer
///         matching `WotsMerkleLib` byte-for-byte for Foundry unit, fuzz, and invariant tests.
library WotsTestHelper {
    bytes32 internal constant LEAF_DOMAIN = keccak256("GALDRION-SHIELD-WOTS-LEAF-v1");
    bytes32 internal constant NODE_DOMAIN = keccak256("GALDRION-SHIELD-MERKLE-NODE-v1");

    function deriveSecret(
        bytes32 masterSeed,
        uint32 leafIndex,
        uint8 chainIdx
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("TEST-WOTS-SK", masterSeed, leafIndex, chainIdx));
    }

    function chainHash(
        bytes32 pubSeed,
        uint32 leafIndex,
        uint8 chainIdx,
        uint8 step,
        bytes32 node
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(pubSeed, leafIndex, chainIdx, step, node));
    }

    function advanceChain(
        bytes32 pubSeed,
        uint32 leafIndex,
        uint8 chainIdx,
        bytes32 startNode,
        uint8 startStep,
        uint8 targetStep
    ) internal pure returns (bytes32 node) {
        node = startNode;
        for (uint8 s = startStep; s < targetStep; ++s) {
            node = chainHash(pubSeed, leafIndex, chainIdx, s, node);
        }
    }

    function computeLeaf(
        bytes32 masterSeed,
        bytes32 pubSeed,
        uint32 leafIndex
    ) internal pure returns (bytes32) {
        bytes memory buf = new bytes(2212);
        bytes32 domain = LEAF_DOMAIN;
        assembly {
            let ptr := add(buf, 32)
            mstore(ptr, domain)
            mstore(add(ptr, 32), pubSeed)
            mstore(add(ptr, 64), shl(224, leafIndex))
        }
        for (uint8 c = 0; c < 67; ++c) {
            bytes32 sk = deriveSecret(masterSeed, leafIndex, c);
            bytes32 pk = advanceChain(pubSeed, leafIndex, c, sk, 0, 15);
            assembly {
                mstore(add(add(buf, 32), add(68, mul(c, 32))), pk)
            }
        }
        return keccak256(buf);
    }

    function hashNode(
        bytes32 pubSeed,
        uint8 level,
        bytes32 left,
        bytes32 right
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(NODE_DOMAIN, pubSeed, level, left, right));
    }

    /// @dev Builds a height-4 (16-leaf) Merkle tree and returns root plus all 16 leaves.
    function buildTreeH4(
        bytes32 masterSeed,
        bytes32 pubSeed
    ) internal pure returns (bytes32 root, bytes32[16] memory leaves) {
        for (uint32 i = 0; i < 16; ++i) {
            leaves[i] = computeLeaf(masterSeed, pubSeed, i);
        }
        bytes32[8] memory l1;
        for (uint256 i = 0; i < 8; ++i) {
            l1[i] = hashNode(pubSeed, 0, leaves[2 * i], leaves[2 * i + 1]);
        }
        bytes32[4] memory l2;
        for (uint256 i = 0; i < 4; ++i) {
            l2[i] = hashNode(pubSeed, 1, l1[2 * i], l1[2 * i + 1]);
        }
        bytes32[2] memory l3;
        for (uint256 i = 0; i < 2; ++i) {
            l3[i] = hashNode(pubSeed, 2, l2[2 * i], l2[2 * i + 1]);
        }
        root = hashNode(pubSeed, 3, l3[0], l3[1]);
    }

    function proofH4(
        bytes32 pubSeed,
        bytes32[16] memory leaves,
        uint32 leafIndex
    ) internal pure returns (bytes32[] memory proof) {
        proof = new bytes32[](4);
        proof[0] = leaves[leafIndex ^ 1];

        bytes32[8] memory l1;
        for (uint256 i = 0; i < 8; ++i) {
            l1[i] = hashNode(pubSeed, 0, leaves[2 * i], leaves[2 * i + 1]);
        }
        proof[1] = l1[(leafIndex >> 1) ^ 1];

        bytes32[4] memory l2;
        for (uint256 i = 0; i < 4; ++i) {
            l2[i] = hashNode(pubSeed, 1, l1[2 * i], l1[2 * i + 1]);
        }
        proof[2] = l2[(leafIndex >> 2) ^ 1];

        bytes32[2] memory l3;
        for (uint256 i = 0; i < 2; ++i) {
            l3[i] = hashNode(pubSeed, 2, l2[2 * i], l2[2 * i + 1]);
        }
        proof[3] = l3[(leafIndex >> 3) ^ 1];
    }

    function signDigest(
        bytes32 masterSeed,
        bytes32 pubSeed,
        uint32 leafIndex,
        bytes32 digest
    ) internal pure returns (bytes32[67] memory sig) {
        uint256 checksum = 0;
        for (uint256 b = 0; b < 32; ++b) {
            uint8 byteVal = uint8(digest[b]);
            uint8 hi = byteVal >> 4;
            uint8 lo = byteVal & 0x0f;
            checksum += (15 - hi) + (15 - lo);

            uint8 cHi = uint8(2 * b);
            uint8 cLo = uint8(2 * b + 1);
            sig[cHi] = advanceChain(pubSeed, leafIndex, cHi, deriveSecret(masterSeed, leafIndex, cHi), 0, hi);
            sig[cLo] = advanceChain(pubSeed, leafIndex, cLo, deriveSecret(masterSeed, leafIndex, cLo), 0, lo);
        }
        for (uint8 j = 0; j < 3; ++j) {
            uint8 nib = uint8((checksum >> ((2 - j) * 4)) & 0x0f);
            uint8 cIdx = 64 + j;
            sig[cIdx] = advanceChain(pubSeed, leafIndex, cIdx, deriveSecret(masterSeed, leafIndex, cIdx), 0, nib);
        }
    }
}

contract MaliciousReentrantReceiver {
    GaldrionShieldVault public vault;
    uint32 public attackLeaf;
    bytes32[67] public attackSig;
    bytes32[] public attackProof;
    uint256 public attackDeadline;
    bool public armed;

    function arm(
        GaldrionShieldVault _vault,
        uint32 _leaf,
        bytes32[67] calldata _sig,
        bytes32[] calldata _proof,
        uint256 _deadline
    ) external {
        vault = _vault;
        attackLeaf = _leaf;
        attackSig = _sig;
        attackProof = _proof;
        attackDeadline = _deadline;
        armed = true;
    }

    receive() external payable {
        if (armed) {
            armed = false;
            vault.executeNative(
                payable(address(this)),
                0.1 ether,
                attackDeadline,
                attackLeaf,
                bytes32(0),
                attackSig,
                attackProof
            );
        }
    }
}

contract GaldrionShieldVaultTest is TestBase {
    bytes32 internal constant MASTER_SEED_1 = keccak256("GALDRION-MASTER-1");
    bytes32 internal constant PUB_SEED_1 = keccak256("GALDRION-PUB-1");
    bytes32 internal constant MASTER_SEED_2 = keccak256("GALDRION-MASTER-2");
    bytes32 internal constant PUB_SEED_2 = keccak256("GALDRION-PUB-2");

    GaldrionShieldFactory internal factory;
    GaldrionShieldVault internal vault;
    bytes32 internal root1;
    bytes32[16] internal leaves1;

    address payable internal recipient = payable(address(0xCAFE));
    address internal coSigner = address(0xB0B);

    function setUp() public {
        vm.warp(1_700_000_000);
        vm.roll(1_000);
        vm.chainId(1);

        (root1, leaves1) = WotsTestHelper.buildTreeH4(MASTER_SEED_1, PUB_SEED_1);
        factory = new GaldrionShieldFactory();
        address vAddr = factory.createVault(root1, PUB_SEED_1, 4, address(0), 0, "Treasury-H4");
        vault = GaldrionShieldVault(payable(vAddr));
        vm.deal(address(vault), 10 ether);
    }

    function test_ExecuteNativeValidWotsProof() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = vault.nativeActionDigest(0, 0, recipient, 1.5 ether, deadline);
        bytes32[67] memory sig = WotsTestHelper.signDigest(MASTER_SEED_1, PUB_SEED_1, 0, digest);
        bytes32[] memory proof = WotsTestHelper.proofH4(PUB_SEED_1, leaves1, 0);

        vault.executeNative(recipient, 1.5 ether, deadline, 0, bytes32(0), sig, proof);

        assertEq(recipient.balance, 1.5 ether, "recipient should receive 1.5 ether");
        assertEq(address(vault).balance, 8.5 ether, "vault balance should drop to 8.5 ether");
        assertEq(vault.usedLeafCount(), 1, "usedLeafCount should be 1");
        assertEq(vault.remainingLeaves(), 15, "remainingLeaves should be 15");
        assertTrue(vault.isLeafUsed(0, 0), "leaf 0 must be marked consumed");
    }

    function test_RevertOnLeafReuseReplayAttack() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 d0 = vault.nativeActionDigest(0, 3, recipient, 1 ether, deadline);
        bytes32[67] memory s0 = WotsTestHelper.signDigest(MASTER_SEED_1, PUB_SEED_1, 3, d0);
        bytes32[] memory p0 = WotsTestHelper.proofH4(PUB_SEED_1, leaves1, 3);
        vault.executeNative(recipient, 1 ether, deadline, 3, bytes32(0), s0, p0);

        // Even a freshly signed second digest on the same leafIndex must revert.
        bytes32 d1 = vault.nativeActionDigest(0, 3, recipient, 0.5 ether, deadline + 1);
        bytes32[67] memory s1 = WotsTestHelper.signDigest(MASTER_SEED_1, PUB_SEED_1, 3, d1);
        vm.expectRevert(GaldrionShieldVault.LeafAlreadyUsed.selector);
        vault.executeNative(recipient, 0.5 ether, deadline + 1, 3, bytes32(0), s1, p0);
    }

    function testFuzz_RejectTamperedSignatureBit(uint256 rawChainIdx, uint256 rawBitPos) public {
        uint256 chainIdx = bound(rawChainIdx, 0, 66);
        uint256 bitPos = bound(rawBitPos, 0, 255);
        uint256 deadline = block.timestamp + 1 hours;

        bytes32 digest = vault.nativeActionDigest(0, 2, recipient, 0.25 ether, deadline);
        bytes32[67] memory sig = WotsTestHelper.signDigest(MASTER_SEED_1, PUB_SEED_1, 2, digest);
        bytes32[] memory proof = WotsTestHelper.proofH4(PUB_SEED_1, leaves1, 2);

        // Flip 1 bit in one WOTS+ chain element.
        sig[chainIdx] = bytes32(uint256(sig[chainIdx]) ^ (uint256(1) << bitPos));

        vm.expectRevert(GaldrionShieldVault.InvalidWotsProof.selector);
        vault.executeNative(recipient, 0.25 ether, deadline, 2, bytes32(0), sig, proof);
    }

    function testFuzz_RejectTamperedMerkleProofBit(uint256 rawLevel, uint256 rawBitPos) public {
        uint256 level = bound(rawLevel, 0, 3);
        uint256 bitPos = bound(rawBitPos, 0, 255);
        uint256 deadline = block.timestamp + 1 hours;

        bytes32 digest = vault.nativeActionDigest(0, 5, recipient, 0.25 ether, deadline);
        bytes32[67] memory sig = WotsTestHelper.signDigest(MASTER_SEED_1, PUB_SEED_1, 5, digest);
        bytes32[] memory proof = WotsTestHelper.proofH4(PUB_SEED_1, leaves1, 5);

        proof[level] = bytes32(uint256(proof[level]) ^ (uint256(1) << bitPos));

        vm.expectRevert(GaldrionShieldVault.InvalidWotsProof.selector);
        vault.executeNative(recipient, 0.25 ether, deadline, 5, bytes32(0), sig, proof);
    }

    function test_RejectCrossChainReplay() public {
        uint256 deadline = block.timestamp + 1 hours;
        // Sign digest bound to Ethereum Mainnet (chainId = 1).
        bytes32 mainnetDigest = vault.nativeActionDigest(0, 1, recipient, 1 ether, deadline);
        bytes32[67] memory sig = WotsTestHelper.signDigest(MASTER_SEED_1, PUB_SEED_1, 1, mainnetDigest);
        bytes32[] memory proof = WotsTestHelper.proofH4(PUB_SEED_1, leaves1, 1);

        // Switch chainId to Base (8453) and attempt replay.
        vm.chainId(8453);
        vm.expectRevert(GaldrionShieldVault.InvalidWotsProof.selector);
        vault.executeNative(recipient, 1 ether, deadline, 1, bytes32(0), sig, proof);
    }

    function test_RejectCrossVaultReplay() public {
        address v2Addr = factory.createVault(root1, PUB_SEED_1, 4, address(0), 0, "Vault-Clone");
        GaldrionShieldVault vault2 = GaldrionShieldVault(payable(v2Addr));
        vm.deal(address(vault2), 5 ether);

        uint256 deadline = block.timestamp + 1 hours;
        bytes32 d1 = vault.nativeActionDigest(0, 4, recipient, 1 ether, deadline);
        bytes32[67] memory sig = WotsTestHelper.signDigest(MASTER_SEED_1, PUB_SEED_1, 4, d1);
        bytes32[] memory proof = WotsTestHelper.proofH4(PUB_SEED_1, leaves1, 4);

        vm.expectRevert(GaldrionShieldVault.InvalidWotsProof.selector);
        vault2.executeNative(recipient, 1 ether, deadline, 4, bytes32(0), sig, proof);
    }

    function test_RejectExpiredDeadline() public {
        uint256 deadline = block.timestamp + 10;
        bytes32 digest = vault.nativeActionDigest(0, 6, recipient, 1 ether, deadline);
        bytes32[67] memory sig = WotsTestHelper.signDigest(MASTER_SEED_1, PUB_SEED_1, 6, digest);
        bytes32[] memory proof = WotsTestHelper.proofH4(PUB_SEED_1, leaves1, 6);

        vm.warp(deadline + 1);
        vm.expectRevert(GaldrionShieldVault.ExpiredDeadline.selector);
        vault.executeNative(recipient, 1 ether, deadline, 6, bytes32(0), sig, proof);
    }

    function test_RotateRootInPlacePreservesAddressAndBalance() public {
        (bytes32 root2, bytes32[16] memory leaves2) = WotsTestHelper.buildTreeH4(MASTER_SEED_2, PUB_SEED_2);
        address originalAddr = address(vault);
        uint256 deadline = block.timestamp + 1 hours;

        // Authorize rotateRoot using leaf 15 of Epoch 0.
        bytes32 rotDigest = vault.rotateRootActionDigest(0, 15, root2, PUB_SEED_2, 4, deadline);
        bytes32[67] memory rotSig = WotsTestHelper.signDigest(MASTER_SEED_1, PUB_SEED_1, 15, rotDigest);
        bytes32[] memory rotProof = WotsTestHelper.proofH4(PUB_SEED_1, leaves1, 15);
        vault.rotateRoot(root2, PUB_SEED_2, 4, deadline, 15, bytes32(0), rotSig, rotProof);

        assertEq(address(vault), originalAddr, "vault address must remain unchanged");
        assertEq(address(vault).balance, 10 ether, "vault balance must remain untouched");
        assertEq(vault.epoch(), 1, "epoch must advance to 1");
        assertEq(vault.merkleRoot(), root2, "merkleRoot must update to root2");
        assertEq(vault.usedLeafCount(), 0, "usedLeafCount must reset for epoch 1");

        // Old Epoch 0 keys must now fail under Epoch 1.
        bytes32 staleDigest = vault.nativeActionDigest(1, 0, recipient, 1 ether, deadline);
        bytes32[67] memory staleSig = WotsTestHelper.signDigest(MASTER_SEED_1, PUB_SEED_1, 0, staleDigest);
        bytes32[] memory staleProof = WotsTestHelper.proofH4(PUB_SEED_1, leaves1, 0);
        vm.expectRevert(GaldrionShieldVault.InvalidWotsProof.selector);
        vault.executeNative(recipient, 1 ether, deadline, 0, bytes32(0), staleSig, staleProof);

        // Fresh Epoch 1 leaf 0 must succeed immediately.
        bytes32 newSigDigest = vault.nativeActionDigest(1, 0, recipient, 2 ether, deadline);
        bytes32[67] memory newSig = WotsTestHelper.signDigest(MASTER_SEED_2, PUB_SEED_2, 0, newSigDigest);
        bytes32[] memory newProof = WotsTestHelper.proofH4(PUB_SEED_2, leaves2, 0);
        vault.executeNative(recipient, 2 ether, deadline, 0, bytes32(0), newSig, newProof);
        assertEq(recipient.balance, 2 ether, "epoch 1 withdrawal must succeed");
    }

    function test_CommitRevealMempoolDefenseFullFlow() public {
        address vAddr = factory.createVault(root1, PUB_SEED_1, 4, address(0), 5, "CommitReveal");
        GaldrionShieldVault guarded = GaldrionShieldVault(payable(vAddr));
        vm.deal(address(guarded), 4 ether);

        uint256 deadline = block.timestamp + 2 hours;
        bytes32 salt = keccak256("RANDOM-SALT");
        bytes32 digest = guarded.nativeActionDigest(0, 7, recipient, 1 ether, deadline);
        bytes32[67] memory sig = WotsTestHelper.signDigest(MASTER_SEED_1, PUB_SEED_1, 7, digest);
        bytes32[] memory proof = WotsTestHelper.proofH4(PUB_SEED_1, leaves1, 7);

        // 1) Missing commit reverts.
        vm.expectRevert(GaldrionShieldVault.MissingCommit.selector);
        guarded.executeNative(recipient, 1 ether, deadline, 7, salt, sig, proof);

        // 2) Commit action.
        bytes32 commitHash = guarded.computeCommitHash(digest, salt, address(this));
        guarded.commitAction(commitHash);

        // 3) Overwriting an active commit reverts (blocks delay-reset DoS).
        vm.expectRevert(GaldrionShieldVault.CommitAlreadyExists.selector);
        guarded.commitAction(commitHash);

        // 4) Reveal before commitDelayBlocks (4 < 5) reverts.
        vm.roll(block.number + 4);
        vm.expectRevert(GaldrionShieldVault.CommitTooFresh.selector);
        guarded.executeNative(recipient, 1 ether, deadline, 7, salt, sig, proof);

        // 5) Reveal at commitDelayBlocks (5 >= 5) succeeds.
        vm.roll(block.number + 1);
        guarded.executeNative(recipient, 1 ether, deadline, 7, salt, sig, proof);
        assertEq(recipient.balance, 1 ether, "commit-reveal withdrawal must succeed");

        // 6) Expired commit (> COMMIT_TTL_BLOCKS) reverts.
        bytes32 d2 = guarded.nativeActionDigest(0, 8, recipient, 1 ether, deadline);
        bytes32 c2 = guarded.computeCommitHash(d2, salt, address(this));
        guarded.commitAction(c2);
        vm.roll(block.number + guarded.COMMIT_TTL_BLOCKS() + 1);
        bytes32[67] memory s2 = WotsTestHelper.signDigest(MASTER_SEED_1, PUB_SEED_1, 8, d2);
        bytes32[] memory p2 = WotsTestHelper.proofH4(PUB_SEED_1, leaves1, 8);
        vm.expectRevert(GaldrionShieldVault.CommitExpired.selector);
        guarded.executeNative(recipient, 1 ether, deadline, 8, salt, s2, p2);
    }

    function test_EcdsaCoSignerAndSovereignPqEviction() public {
        address vAddr = factory.createVault(root1, PUB_SEED_1, 4, coSigner, 0, "DualGuard");
        GaldrionShieldVault dual = GaldrionShieldVault(payable(vAddr));
        vm.deal(address(dual), 3 ether);

        uint256 deadline = block.timestamp + 1 hours;
        bytes32 d0 = dual.nativeActionDigest(0, 0, recipient, 1 ether, deadline);
        bytes32[67] memory s0 = WotsTestHelper.signDigest(MASTER_SEED_1, PUB_SEED_1, 0, d0);
        bytes32[] memory p0 = WotsTestHelper.proofH4(PUB_SEED_1, leaves1, 0);

        // Non-cosigner cannot withdraw.
        vm.expectRevert(GaldrionShieldVault.UnauthorizedCoSigner.selector);
        dual.executeNative(recipient, 1 ether, deadline, 0, bytes32(0), s0, p0);

        // Sovereign PQ holder can evict compromised ECDSA co-signer from ANY address via updateGuard.
        bytes32 gDigest = dual.updateGuardActionDigest(0, 1, address(0), 0, deadline);
        bytes32[67] memory gSig = WotsTestHelper.signDigest(MASTER_SEED_1, PUB_SEED_1, 1, gDigest);
        bytes32[] memory gProof = WotsTestHelper.proofH4(PUB_SEED_1, leaves1, 1);
        dual.updateGuard(address(0), 0, deadline, 1, bytes32(0), gSig, gProof);
        assertEq(dual.ecdsaCoSigner(), address(0), "coSigner must be evicted");

        // Now pure-PQ withdrawal succeeds without coSigner.
        dual.executeNative(recipient, 1 ether, deadline, 0, bytes32(0), s0, p0);
        assertEq(recipient.balance, 1 ether, "pure PQ sweep after eviction must succeed");
    }

    function test_ExecuteERC20AndFactoryIndexing() public {
        MockERC20 token = new MockERC20();
        token.mint(address(vault), 500 ether);

        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = vault.erc20ActionDigest(0, 9, address(token), recipient, 125 ether, deadline);
        bytes32[67] memory sig = WotsTestHelper.signDigest(MASTER_SEED_1, PUB_SEED_1, 9, digest);
        bytes32[] memory proof = WotsTestHelper.proofH4(PUB_SEED_1, leaves1, 9);

        vault.executeERC20(address(token), recipient, 125 ether, deadline, 9, bytes32(0), sig, proof);
        assertEq(token.balanceOf(recipient), 125 ether, "recipient must receive 125 tokens");
        assertEq(factory.totalVaults(), 1, "factory should track 1 vault");
        assertEq(factory.getVaultsByCreator(address(this)).length, 1, "creator index should track 1 vault");
    }

    function test_ReentrancyGuardBlocksMaliciousReceiver() public {
        MaliciousReentrantReceiver attacker = new MaliciousReentrantReceiver();
        uint256 deadline = block.timestamp + 1 hours;

        bytes32 d0 = vault.nativeActionDigest(0, 10, address(attacker), 0.1 ether, deadline);
        bytes32[67] memory s0 = WotsTestHelper.signDigest(MASTER_SEED_1, PUB_SEED_1, 10, d0);
        bytes32[] memory p0 = WotsTestHelper.proofH4(PUB_SEED_1, leaves1, 10);

        bytes32 d1 = vault.nativeActionDigest(0, 11, address(attacker), 0.1 ether, deadline);
        bytes32[67] memory s1 = WotsTestHelper.signDigest(MASTER_SEED_1, PUB_SEED_1, 11, d1);
        bytes32[] memory p1 = WotsTestHelper.proofH4(PUB_SEED_1, leaves1, 11);

        attacker.arm(vault, 11, s1, p1, deadline);

        vm.expectRevert(GaldrionShieldVault.TransferFailed.selector);
        vault.executeNative(payable(address(attacker)), 0.1 ether, deadline, 10, bytes32(0), s0, p0);
    }
}

/// @notice Bounded Foundry stateful invariant handler exercising deposits, WOTS+ withdrawals,
///         and in-place `rotateRoot()` across multiple epochs.
contract ShieldVaultHandler is TestBase {
    GaldrionShieldVault public vault;
    bytes32 public activeMasterSeed;
    bytes32 public activePubSeed;
    bytes32[16] public activeLeaves;
    uint32 public nextLeaf;

    uint256 public ghostDeposited;
    uint256 public ghostWithdrawn;
    uint32 public ghostExpectedEpoch;

    constructor(GaldrionShieldVault _vault, bytes32 _masterSeed, bytes32 _pubSeed, bytes32[16] memory _leaves) {
        vault = _vault;
        activeMasterSeed = _masterSeed;
        activePubSeed = _pubSeed;
        activeLeaves = _leaves;
        ghostDeposited = address(_vault).balance;
    }

    function deposit(uint96 rawAmt) external {
        uint256 amt = bound(rawAmt, 1, 2 ether);
        vm.deal(address(this), amt);
        (bool ok, ) = address(vault).call{value: amt}("");
        require(ok, "deposit failed");
        ghostDeposited += amt;
    }

    function withdraw(uint96 rawAmt) external {
        if (nextLeaf >= 15) return; // keep leaf 15 for rotation
        uint256 bal = address(vault).balance;
        if (bal == 0) return;
        uint256 amt = bound(rawAmt, 1, bal);
        uint32 leafIdx = nextLeaf++;
        uint32 ep = vault.epoch();
        uint256 deadline = block.timestamp + 1 hours;

        bytes32 digest = vault.nativeActionDigest(ep, leafIdx, address(0xBEEF), amt, deadline);
        bytes32[67] memory sig = WotsTestHelper.signDigest(activeMasterSeed, activePubSeed, leafIdx, digest);
        bytes32[] memory proof = WotsTestHelper.proofH4(activePubSeed, activeLeaves, leafIdx);

        vault.executeNative(payable(address(0xBEEF)), amt, deadline, leafIdx, bytes32(0), sig, proof);
        ghostWithdrawn += amt;
    }

    function rotateTree(uint256 seedSalt) external {
        if (nextLeaf >= 16) return;
        uint32 leafIdx = nextLeaf++;
        uint32 ep = vault.epoch();
        uint256 deadline = block.timestamp + 1 hours;

        bytes32 nextMaster = keccak256(abi.encodePacked("ROT-MASTER", ep, seedSalt));
        bytes32 nextPub = keccak256(abi.encodePacked("ROT-PUB", ep, seedSalt));
        (bytes32 nextRoot, bytes32[16] memory nextLeaves) = WotsTestHelper.buildTreeH4(nextMaster, nextPub);

        bytes32 digest = vault.rotateRootActionDigest(ep, leafIdx, nextRoot, nextPub, 4, deadline);
        bytes32[67] memory sig = WotsTestHelper.signDigest(activeMasterSeed, activePubSeed, leafIdx, digest);
        bytes32[] memory proof = WotsTestHelper.proofH4(activePubSeed, activeLeaves, leafIdx);

        vault.rotateRoot(nextRoot, nextPub, 4, deadline, leafIdx, bytes32(0), sig, proof);

        activeMasterSeed = nextMaster;
        activePubSeed = nextPub;
        activeLeaves = nextLeaves;
        nextLeaf = 0;
        ghostExpectedEpoch = ep + 1;
    }
}

contract GaldrionShieldVaultInvariantTest is TestBase {
    GaldrionShieldVault internal vault;
    ShieldVaultHandler internal handler;

    function setUp() public {
        vm.warp(1_700_000_000);
        vm.chainId(1);
        bytes32 m0 = keccak256("INV-MASTER-0");
        bytes32 p0 = keccak256("INV-PUB-0");
        (bytes32 r0, bytes32[16] memory l0) = WotsTestHelper.buildTreeH4(m0, p0);
        vault = new GaldrionShieldVault(r0, p0, 4, address(0), 0, "Invariant-Vault");
        vm.deal(address(vault), 5 ether);

        handler = new ShieldVaultHandler(vault, m0, p0, l0);
    }

    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    function invariant_VaultBalanceMatchesNetAccounting() public view {
        assertEq(
            address(vault).balance,
            handler.ghostDeposited() - handler.ghostWithdrawn(),
            "vault balance drifted from deposits minus withdrawals"
        );
    }

    function invariant_LeafCounterAndEpochStayConsistent() public view {
        assertEq(vault.epoch(), handler.ghostExpectedEpoch(), "epoch mismatch");
        assertTrue(vault.usedLeafCount() <= vault.totalLeaves(), "usedLeafCount exceeded totalLeaves");
        assertEq(vault.usedLeafCount(), handler.nextLeaf(), "usedLeafCount diverged from monotonic counter");
    }
}
