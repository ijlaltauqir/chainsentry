// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title EvidenceRegistry
/// @notice Append-only register of Merkle roots, one per batch of security alerts.
/// @dev Only hashes are stored. There is deliberately no function that edits or removes a
///      batch, not even for the owner: the register is only useful as evidence if nobody
///      can rewrite it.
contract EvidenceRegistry {
    struct Batch {
        bytes32 root;
        bytes32 modelHash;
        address sensor;
        uint64 anchoredAt;
        uint32 alertCount;
    }

    address public owner;
    address public pendingOwner;
    mapping(address => bool) public isSensor;

    Batch[] private _batches;
    mapping(bytes32 => uint256) private _idPlusOne; // 0 means the root was never anchored

    event BatchAnchored(
        uint256 indexed batchId,
        bytes32 indexed root,
        address indexed sensor,
        bytes32 modelHash,
        uint32 alertCount
    );
    event SensorUpdated(address indexed sensor, bool allowed);
    event OwnershipTransferStarted(address indexed from, address indexed to);
    event OwnershipTransferred(address indexed from, address indexed to);

    error NotOwner();
    error NotPendingOwner();
    error NotSensor();
    error ZeroAddress();
    error EmptyBatch();
    error RootAlreadyAnchored();
    error UnknownBatch();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    constructor() {
        owner = msg.sender;
        isSensor[msg.sender] = true;
        emit OwnershipTransferred(address(0), msg.sender);
        emit SensorUpdated(msg.sender, true);
    }

    // --- access control -----------------------------------------------------------------

    /// @notice Allow or stop a sensor. Batches it already anchored stay on record.
    function setSensor(address sensor, bool allowed) external onlyOwner {
        if (sensor == address(0)) revert ZeroAddress();
        isSensor[sensor] = allowed;
        emit SensorUpdated(sensor, allowed);
    }

    /// @notice Two-step transfer, so a mistyped address cannot lock the registry.
    function transferOwnership(address to) external onlyOwner {
        if (to == address(0)) revert ZeroAddress();
        pendingOwner = to;
        emit OwnershipTransferStarted(owner, to);
    }

    function acceptOwnership() external {
        if (msg.sender != pendingOwner) revert NotPendingOwner();
        emit OwnershipTransferred(owner, msg.sender);
        owner = msg.sender;
        delete pendingOwner;
    }

    // --- evidence -----------------------------------------------------------------------

    /// @notice Record one batch of alerts.
    /// @param root       Merkle root over the alert hashes in the batch.
    /// @param modelHash  SHA-256 of the detection model that raised the alerts.
    /// @param alertCount Number of alerts under the root.
    function anchor(bytes32 root, bytes32 modelHash, uint32 alertCount)
        external
        returns (uint256 batchId)
    {
        if (!isSensor[msg.sender]) revert NotSensor();
        if (root == bytes32(0) || alertCount == 0) revert EmptyBatch();
        if (_idPlusOne[root] != 0) revert RootAlreadyAnchored();

        batchId = _batches.length;
        _idPlusOne[root] = batchId + 1;
        _batches.push(Batch(root, modelHash, msg.sender, uint64(block.timestamp), alertCount));
        emit BatchAnchored(batchId, root, msg.sender, modelHash, alertCount);
    }

    function batchCount() external view returns (uint256) {
        return _batches.length;
    }

    function getBatch(uint256 batchId) external view returns (Batch memory) {
        if (batchId >= _batches.length) revert UnknownBatch();
        return _batches[batchId];
    }

    /// @notice Look up a batch by its root. Lets a sensor recover after a crash.
    function findBatch(bytes32 root) external view returns (bool found, uint256 batchId) {
        uint256 stored = _idPlusOne[root];
        return stored == 0 ? (false, 0) : (true, stored - 1);
    }

    /// @notice Check that one alert belongs to a batch, without seeing any other alert.
    /// @dev Leaves and inner nodes are hashed with different prefixes (0x00 and 0x01), so an
    ///      inner node can never be passed off as an alert. Pairs are sorted before hashing.
    function verifyAlert(uint256 batchId, bytes32 alertHash, bytes32[] calldata proof)
        external
        view
        returns (bool)
    {
        if (batchId >= _batches.length) revert UnknownBatch();
        bytes32 node = keccak256(abi.encodePacked(bytes1(0x00), alertHash));
        for (uint256 i = 0; i < proof.length; ++i) {
            bytes32 sibling = proof[i];
            node = node < sibling
                ? keccak256(abi.encodePacked(bytes1(0x01), node, sibling))
                : keccak256(abi.encodePacked(bytes1(0x01), sibling, node));
        }
        return node == _batches[batchId].root;
    }
}
