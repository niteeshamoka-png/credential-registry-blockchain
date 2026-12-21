// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";

/**
 * @title CredentialRegistry
 * @notice Stores salted document commitments and credential status.
 * @dev Personal information and the salt must remain off-chain.
 */
contract CredentialRegistry is AccessControl, Pausable {
    bytes32 public constant ISSUER_ROLE = keccak256("ISSUER_ROLE");

    enum Status {
        None,
        Pending,
        Active,
        Suspended,
        Revoked,
        Superseded,
        Declined
    }

    struct Credential {
        bytes32 commitment;
        address holder;
        uint64 expiresAt;
        Status status;
        address issuer;
    }

    mapping(bytes32 => Credential) private _credentials;

    error InvalidInput();
    error AlreadyExists(bytes32 id);
    error NotIssuerOfRecord();
    error NotHolder();
    error WrongStatus(Status current);
    error InvalidReplacement();

    event CredentialIssued(
        bytes32 indexed id,
        address indexed issuer,
        address indexed holder,
        bytes32 commitment,
        uint64 expiresAt
    );
    event StatusChanged(
        bytes32 indexed id,
        Status from,
        Status to,
        address indexed actor
    );
    event CredentialSuperseded(
        bytes32 indexed oldId,
        bytes32 indexed newId
    );

    modifier onlyIssuerOfRecord(bytes32 id) {
        _checkRole(ISSUER_ROLE);
        if (_credentials[id].issuer != msg.sender) {
            revert NotIssuerOfRecord();
        }
        _;
    }

    modifier inStatus(bytes32 id, Status expected) {
        Status current = _credentials[id].status;
        if (current != expected) revert WrongStatus(current);
        _;
    }

    constructor(address admin) {
        if (admin == address(0)) revert InvalidInput();
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
    }

    /// @notice Pause issue, acceptance, reinstatement and superseding.
    function pause() external onlyRole(DEFAULT_ADMIN_ROLE) {
        _pause();
    }

    /// @notice Resume operations restricted by whenNotPaused.
    function unpause() external onlyRole(DEFAULT_ADMIN_ROLE) {
        _unpause();
    }

    /// @notice Issue a new credential in Pending status.
    function issue(
        bytes32 id,
        address holder,
        bytes32 commitment,
        uint64 expiresAt
    ) external onlyRole(ISSUER_ROLE) whenNotPaused {
        _issue(id, holder, commitment, expiresAt);
    }

    /// @notice Holder accepts a pending credential.
    function accept(bytes32 id)
        external
        whenNotPaused
        inStatus(id, Status.Pending)
    {
        if (_credentials[id].holder != msg.sender) revert NotHolder();
        _move(id, Status.Active);
    }

    /// @notice Holder declines a pending credential.
    function decline(bytes32 id) external inStatus(id, Status.Pending) {
        if (_credentials[id].holder != msg.sender) revert NotHolder();
        _move(id, Status.Declined);
    }

    /// @notice Issuer of record suspends its active credential.
    function suspend(bytes32 id)
        external
        onlyIssuerOfRecord(id)
        inStatus(id, Status.Active)
    {
        _move(id, Status.Suspended);
    }

    /// @notice Issuer of record reinstates its suspended credential.
    function reinstate(bytes32 id)
        external
        onlyIssuerOfRecord(id)
        whenNotPaused
        inStatus(id, Status.Suspended)
    {
        _move(id, Status.Active);
    }

    /// @notice Replace an active or suspended credential with a new Pending ID.
    function supersede(
        bytes32 oldId,
        bytes32 newId,
        bytes32 newCommitment,
        uint64 newExpiresAt
    )
        external
        onlyIssuerOfRecord(oldId)
        whenNotPaused
    {
        Credential storage oldCredential = _credentials[oldId];
        if (
            oldCredential.status != Status.Active &&
            oldCredential.status != Status.Suspended
        ) {
            revert WrongStatus(oldCredential.status);
        }
        if (newId == oldId) revert InvalidReplacement();

        address holder = oldCredential.holder;
        _issue(newId, holder, newCommitment, newExpiresAt);
        _move(oldId, Status.Superseded);
        emit CredentialSuperseded(oldId, newId);
    }

    /// @notice Permanently revoke. Issuer of record or administrator.
    function revoke(bytes32 id) external {
        Credential storage credential = _credentials[id];

        if (!hasRole(DEFAULT_ADMIN_ROLE, msg.sender)) {
            _checkRole(ISSUER_ROLE);
            if (credential.issuer != msg.sender) {
                revert NotIssuerOfRecord();
            }
        }

        Status current = credential.status;
        if (
            current != Status.Pending &&
            current != Status.Active &&
            current != Status.Suspended
        ) {
            revert WrongStatus(current);
        }

        _move(id, Status.Revoked);
    }

    /// @notice Check whether a presented document matches an active, unexpired record.
    function verify(bytes32 id, bytes32 commitment)
        external
        view
        returns (bool valid, Status status)
    {
        Credential storage credential = _credentials[id];
        status = credential.status;
        valid =
            status == Status.Active &&
            credential.commitment == commitment &&
            (credential.expiresAt == 0 || block.timestamp < credential.expiresAt);
    }

    /// @notice Return the stored credential fields.
    function getCredential(bytes32 id)
        external
        view
        returns (Credential memory)
    {
        return _credentials[id];
    }

    function _issue(
        bytes32 id,
        address holder,
        bytes32 commitment,
        uint64 expiresAt
    ) private {
        if (_credentials[id].status != Status.None) revert AlreadyExists(id);
        if (
            holder == address(0) ||
            holder == msg.sender ||
            commitment == bytes32(0)
        ) {
            revert InvalidInput();
        }
        if (expiresAt != 0 && expiresAt <= block.timestamp) {
            revert InvalidInput();
        }

        _credentials[id] = Credential({
            commitment: commitment,
            holder: holder,
            expiresAt: expiresAt,
            status: Status.Pending,
            issuer: msg.sender
        });

        emit CredentialIssued(id, msg.sender, holder, commitment, expiresAt);
    }

    function _move(bytes32 id, Status to) private {
        Status from = _credentials[id].status;
        _credentials[id].status = to;
        emit StatusChanged(id, from, to, msg.sender);
    }
}
