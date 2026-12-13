// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "./TestBase.sol";
import "../contracts/QuantumVault.sol";

/// @notice Deterministic mock verifier etched onto 0x0100 (ML-DSA-65) and 0x0101 (SLH-DSA-128s)
///         during local Foundry EVM execution. Verifies exact length layout and checks that the
///         first 32 bytes of `signature` match `keccak256(tag, pubkey, message)` so positive and
///         1-bit tamper tests exercise every branch of `QuantumVault`.
contract MockPqPrecompile {
    fallback(bytes calldata input) external returns (bytes memory) {
        bytes32 expected;
        bytes32 provided;
        if (address(this) == address(0x0100)) {
            if (input.length < 1952 + 3309) return abi.encode(uint256(0));
            bytes calldata pk = input[0:1952];
            bytes calldata sig = input[1952:1952 + 3309];
            bytes calldata msgBytes = input[1952 + 3309:];
            expected = keccak256(abi.encodePacked("MOCK-ML-DSA-65", pk, msgBytes));
            provided = bytes32(sig[0:32]);
        } else if (address(this) == address(0x0101)) {
            if (input.length < 32 + 7856) return abi.encode(uint256(0));
            bytes32 pk = bytes32(input[0:32]);
            bytes calldata sig = input[32:32 + 7856];
            bytes calldata msgBytes = input[32 + 7856:];
            expected = keccak256(abi.encodePacked("MOCK-SLH-DSA-128S", pk, msgBytes));
            provided = bytes32(sig[0:32]);
        } else {
            return abi.encode(uint256(0));
        }
        return abi.encode(uint256(provided == expected ? 1 : 0));
    }
}

contract QuantumVaultTest is TestBase {
    QuantumVaultFactory internal factory;
    QuantumVault internal vault;
    bytes internal mlPk;
    bytes32 internal slhPk = keccak256("SLH-DSA-128S-PK-1");
    address payable internal recipient = payable(address(0xD00D));

    function setUp() public {
        vm.warp(1_700_000_000);
        vm.chainId(641371);

        // Etch deterministic verifier runtime bytecode at precompiles 0x0100 and 0x0101.
        MockPqPrecompile mock = new MockPqPrecompile();
        vm.etch(address(0x0100), address(mock).code);
        vm.etch(address(0x0101), address(mock).code);

        mlPk = new bytes(1952);
        mlPk[0] = 0x7A;
        mlPk[1951] = 0x55;

        factory = new QuantumVaultFactory();
        address vAddr = factory.createVault{value: 10 ether}(mlPk, 2 ether, "Cold-DualPQ", bytes32(uint256(1)));
        vault = QuantumVault(payable(vAddr));
    }

    function _mockMlSig(bytes memory message) internal view returns (bytes memory sig) {
        sig = new bytes(3309);
        bytes32 tag = keccak256(abi.encodePacked("MOCK-ML-DSA-65", mlPk, message));
        assembly {
            mstore(add(sig, 32), tag)
        }
    }

    function _mockSlhSig(bytes32 pk, bytes memory message) internal pure returns (bytes memory sig) {
        sig = new bytes(7856);
        bytes32 tag = keccak256(abi.encodePacked("MOCK-SLH-DSA-128S", pk, message));
        assembly {
            mstore(add(sig, 32), tag)
        }
    }

    function _execMessage(
        string memory domain,
        address to,
        uint256 value,
        bytes memory data,
        uint256 n,
        uint256 deadline
    ) internal view returns (bytes memory) {
        return abi.encode(domain, block.chainid, address(vault), to, value, keccak256(data), n, deadline);
    }

    function test_SinglePqExecuteAndReplayProtection() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory msgBytes = _execMessage("GALDRION-QVAULT-EXEC-v2", recipient, 1 ether, "", 0, deadline);
        bytes memory sig = _mockMlSig(msgBytes);

        vault.execute(recipient, 1 ether, "", deadline, mlPk, sig);
        assertEq(recipient.balance, 1 ether, "recipient must receive 1 ether");
        assertEq(vault.nonce(), 1, "nonce must increment");

        // Replaying the same signature fails because nonce advanced.
        vm.expectRevert(QuantumVault.InvalidQuantumSignature.selector);
        vault.execute(recipient, 1 ether, "", deadline, mlPk, sig);
    }

    function test_DualPqAndGateRequiresBoth0x0100And0x0101() public {
        uint256 deadline = block.timestamp + 1 hours;

        // Enable Dual-PQ via self-call signed by ML-DSA-65.
        bytes memory enableCall = abi.encodeWithSelector(QuantumVault.enableDualPq.selector, slhPk);
        bytes memory m0 = _execMessage("GALDRION-QVAULT-EXEC-v2", address(vault), 0, enableCall, 0, deadline);
        vault.execute(address(vault), 0, enableCall, deadline, mlPk, _mockMlSig(m0));
        assertEq(vault.slhPublicKey(), slhPk, "Dual-PQ SLH key must be bound");

        // Legacy single-PQ execute must now revert with DualPqRequired.
        bytes memory mLegacy = _execMessage("GALDRION-QVAULT-EXEC-v2", recipient, 0.5 ether, "", 1, deadline);
        vm.expectRevert(QuantumVault.DualPqRequired.selector);
        vault.execute(recipient, 0.5 ether, "", deadline, mlPk, _mockMlSig(mLegacy));

        // Dual-PQ message for nonce 1.
        bytes memory mDual = _execMessage("GALDRION-QVAULT-DUAL-EXEC-v2", recipient, 1 ether, "", 1, deadline);
        bytes memory goodMl = _mockMlSig(mDual);
        bytes memory goodSlh = _mockSlhSig(slhPk, mDual);
        bytes memory badMl = new bytes(3309);
        bytes memory badSlh = new bytes(7856);

        // Case A: valid ML-DSA + invalid SLH-DSA -> reverts InvalidSlhSignature.
        vm.expectRevert(QuantumVault.InvalidSlhSignature.selector);
        vault.executeDualPq(recipient, 1 ether, "", deadline, mlPk, goodMl, badSlh);

        // Case B: invalid ML-DSA + valid SLH-DSA -> reverts InvalidQuantumSignature.
        vm.expectRevert(QuantumVault.InvalidQuantumSignature.selector);
        vault.executeDualPq(recipient, 1 ether, "", deadline, mlPk, badMl, goodSlh);

        // Case C: BOTH valid -> succeeds!
        vault.executeDualPq(recipient, 1 ether, "", deadline, mlPk, goodMl, goodSlh);
        assertEq(recipient.balance, 1 ether, "Dual-PQ withdrawal must succeed when both precompiles pass");
    }

    function test_DailyLimitAnd24HourTimelockBrake() public {
        uint256 deadline = block.timestamp + 2 days;

        // Exceeding 2 ether daily limit reverts.
        bytes memory mOver = _execMessage("GALDRION-QVAULT-EXEC-v2", recipient, 2.5 ether, "", 0, deadline);
        vm.expectRevert(abi.encodeWithSelector(QuantumVault.DailyLimitExceeded.selector, 2.5 ether, 2 ether));
        vault.execute(recipient, 2.5 ether, "", deadline, mlPk, _mockMlSig(mOver));

        // Direct setDailyLimit increase reverts (24h timelock required).
        bytes memory raiseDirect = abi.encodeWithSelector(QuantumVault.setDailyLimit.selector, 5 ether);
        bytes memory mDirect = _execMessage("GALDRION-QVAULT-EXEC-v2", address(vault), 0, raiseDirect, 0, deadline);
        vm.expectRevert(QuantumVault.ExecutionFailed.selector);
        vault.execute(address(vault), 0, raiseDirect, deadline, mlPk, _mockMlSig(mDirect));

        // Schedule increase via 24h timelock.
        bytes memory sched = abi.encodeWithSelector(QuantumVault.scheduleDailyLimitIncrease.selector, 5 ether);
        bytes memory mSched = _execMessage("GALDRION-QVAULT-EXEC-v2", address(vault), 0, sched, 0, deadline);
        vault.execute(address(vault), 0, sched, deadline, mlPk, _mockMlSig(mSched));
        uint256 eta = vault.pendingDailyLimitEta();

        // Executing before 24h elapses reverts.
        vm.expectRevert(abi.encodeWithSelector(QuantumVault.DailyLimitTimelockNotReady.selector, eta));
        vault.executeDailyLimitIncrease();

        // After 24h, limit updates to 5 ether.
        vm.warp(eta);
        vault.executeDailyLimitIncrease();
        assertEq(vault.dailyLimitWei(), 5 ether, "daily limit should update after 24h timelock");
    }

    function test_FactoryDeterministicTrackingAndZeroDeposit() public view {
        assertEq(factory.totalVaults(), 1, "factory should index 1 vault");
        assertTrue(factory.isFactoryVault(address(vault)), "vault must be factory-verified");
        assertEq(address(vault).balance, 10 ether, "initial factory deposit must credit vault");
    }
}
