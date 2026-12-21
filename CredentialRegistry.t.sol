// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {CredentialRegistry} from "../src/CredentialRegistry.sol";

contract CredentialRegistryTest is Test {
    CredentialRegistry internal registry;

    address internal admin = address(0xA11CE);
    address internal issuer = address(0xBEEF);
    address internal secondIssuer = address(0xCAFE);
    address internal student = address(0x1234);
    address internal stranger = address(0x5678);

    bytes32 internal constant ID = keccak256("credential-1");
    bytes32 internal constant NEW_ID = keccak256("credential-2");
    bytes32 internal constant COMMITMENT = keccak256("salt-and-document");
    bytes32 internal constant NEW_COMMITMENT = keccak256("new-salt-and-document");

    function setUp() public {
        vm.prank(admin);
        registry = new CredentialRegistry(admin);

        vm.startPrank(admin);
        registry.grantRole(registry.ISSUER_ROLE(), issuer);
        registry.grantRole(registry.ISSUER_ROLE(), secondIssuer);
        vm.stopPrank();
    }

    function _issue(bytes32 id) internal {
        vm.prank(issuer);
        registry.issue(id, student, COMMITMENT, 0);
    }

    function _issueAndAccept(bytes32 id) internal {
        _issue(id);
        vm.prank(student);
        registry.accept(id);
    }

    function test01_IssueCreatesPendingCredential() public {
        _issue(ID);
        (,,,, CredentialRegistry.Status status) = registry.getCredential(ID);
        assertEq(uint256(status), uint256(CredentialRegistry.Status.Pending));
    }

    function test02_HolderCanAccept() public {
        _issue(ID);
        vm.prank(student);
        registry.accept(ID);
        (bool valid, CredentialRegistry.Status status) = registry.verify(ID, COMMITMENT);
        assertTrue(valid);
        assertEq(uint256(status), uint256(CredentialRegistry.Status.Active));
    }

    function test03_HolderCanDecline() public {
        _issue(ID);
        vm.prank(student);
        registry.decline(ID);
        (,,,, CredentialRegistry.Status status) = registry.getCredential(ID);
        assertEq(uint256(status), uint256(CredentialRegistry.Status.Declined));
    }

    function test04_ActiveCredentialCanBeSuspended() public {
        _issueAndAccept(ID);
        vm.prank(issuer);
        registry.suspend(ID);
        (,,,, CredentialRegistry.Status status) = registry.getCredential(ID);
        assertEq(uint256(status), uint256(CredentialRegistry.Status.Suspended));
    }

    function test05_SuspendedCredentialCanBeReinstated() public {
        _issueAndAccept(ID);
        vm.prank(issuer);
        registry.suspend(ID);
        vm.prank(issuer);
        registry.reinstate(ID);
        (bool valid,) = registry.verify(ID, COMMITMENT);
        assertTrue(valid);
    }

    function test06_IssuerCanRevokeOwnCredential() public {
        _issueAndAccept(ID);
        vm.prank(issuer);
        registry.revoke(ID);
        (bool valid, CredentialRegistry.Status status) = registry.verify(ID, COMMITMENT);
        assertFalse(valid);
        assertEq(uint256(status), uint256(CredentialRegistry.Status.Revoked));
    }

    function test07_AdminCanRevokeCredential() public {
        _issue(ID);
        vm.prank(admin);
        registry.revoke(ID);
        (,,,, CredentialRegistry.Status status) = registry.getCredential(ID);
        assertEq(uint256(status), uint256(CredentialRegistry.Status.Revoked));
    }

    function test08_VerifyRejectsWrongCommitment() public {
        _issueAndAccept(ID);
        (bool valid,) = registry.verify(ID, keccak256("different-document"));
        assertFalse(valid);
    }

    function test09_VerifyRejectsExpiredCredential() public {
        uint64 expiry = uint64(block.timestamp + 1 days);
        vm.prank(issuer);
        registry.issue(ID, student, COMMITMENT, expiry);
        vm.prank(student);
        registry.accept(ID);

        vm.warp(uint256(expiry));
        (bool valid, CredentialRegistry.Status status) = registry.verify(ID, COMMITMENT);
        assertFalse(valid);
        assertEq(uint256(status), uint256(CredentialRegistry.Status.Active));
    }

    function test10_OutsiderCannotIssue() public {
        vm.prank(stranger);
        vm.expectRevert();
        registry.issue(ID, student, COMMITMENT, 0);
    }

    function test11_DuplicateIdCannotBeUsed() public {
        _issue(ID);
        vm.prank(issuer);
        vm.expectRevert(
            abi.encodeWithSelector(CredentialRegistry.AlreadyExists.selector, ID)
        );
        registry.issue(ID, student, NEW_COMMITMENT, 0);
    }

    function test12_ImpostorCannotAccept() public {
        _issue(ID);
        vm.prank(stranger);
        vm.expectRevert(CredentialRegistry.NotHolder.selector);
        registry.accept(ID);
    }

    function test13_SecondIssuerCannotSuspendAnotherIssuersRecord() public {
        _issueAndAccept(ID);
        vm.prank(secondIssuer);
        vm.expectRevert(CredentialRegistry.NotIssuerOfRecord.selector);
        registry.suspend(ID);
    }

    function test14_RevokedCredentialCannotBeReinstated() public {
        _issueAndAccept(ID);
        vm.prank(issuer);
        registry.revoke(ID);

        vm.prank(issuer);
        vm.expectRevert(
            abi.encodeWithSelector(
                CredentialRegistry.WrongStatus.selector,
                CredentialRegistry.Status.Revoked
            )
        );
        registry.reinstate(ID);
    }

    function test15_PausedRegistryBlocksIssue() public {
        vm.prank(admin);
        registry.pause();

        vm.prank(issuer);
        vm.expectRevert();
        registry.issue(ID, student, COMMITMENT, 0);
    }

    function test16_IssuerCanSupersedeActiveCredential() public {
        _issueAndAccept(ID);

        vm.prank(issuer);
        registry.supersede(ID, NEW_ID, NEW_COMMITMENT, 0);

        (,,,, CredentialRegistry.Status oldStatus) = registry.getCredential(ID);
        (,,,, CredentialRegistry.Status newStatus) = registry.getCredential(NEW_ID);

        assertEq(uint256(oldStatus), uint256(CredentialRegistry.Status.Superseded));
        assertEq(uint256(newStatus), uint256(CredentialRegistry.Status.Pending));
    }

    function test17_DeclinedCredentialCannotBeAcceptedAgain() public {
        _issue(ID);
        vm.prank(student);
        registry.decline(ID);

        vm.prank(student);
        vm.expectRevert(
            abi.encodeWithSelector(
                CredentialRegistry.WrongStatus.selector,
                CredentialRegistry.Status.Declined
            )
        );
        registry.accept(ID);
    }
}
