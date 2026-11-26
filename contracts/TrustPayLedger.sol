// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title TrustPayLedger
 * @author Anand (1NH24CS019) & Anirudh Makam (1NH24CS021)
 * @notice Smart contract for anchoring SHA-256 hashes of payment risk investigation reports.
 *         Ensures tamper-evident incident recording for the TrustPay AI system.
 * @dev Course: 24CSE57 Societal Based Mini Project - New Horizon College of Engineering
 */
contract TrustPayLedger {
    // Structure defining an anchored incident record
    struct IncidentRecord {
        string caseId;
        string reportHash;     // SHA-256 hexadecimal string of the canonical incident report
        string riskCategory;   // LOW, MEDIUM, HIGH, CRITICAL
        uint256 riskScore;     // 0 to 100
        uint256 timestamp;     // Block timestamp when anchored
        address reporter;      // Address that anchored this record
        bool exists;
    }

    // Owner / Administrator address
    address public owner;

    // Mapping from caseId to its IncidentRecord
    mapping(string => IncidentRecord) private incidents;

    // List of all recorded case IDs for auditing
    string[] private caseIds;

    // Events
    event IncidentRecorded(
        string indexed caseId,
        string reportHash,
        string riskCategory,
        uint256 riskScore,
        uint256 timestamp,
        address indexed reporter
    );

    event IncidentVerified(
        string indexed caseId,
        bool isValid,
        string storedHash,
        string providedHash,
        uint256 timestamp
    );

    modifier onlyOwner() {
        require(msg.sender == owner, "Only contract owner can execute this");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    /**
     * @notice Anchor a new incident report hash on-chain.
     * @param caseId Unique case identifier (e.g. CASE-2026-001)
     * @param reportHash SHA-256 digest of the canonical incident report
     * @param riskCategory Risk verdict (LOW, MEDIUM, HIGH, CRITICAL)
     * @param riskScore Numeric risk score (0-100)
     */
    function recordIncident(
        string calldata caseId,
        string calldata reportHash,
        string calldata riskCategory,
        uint256 riskScore
    ) external {
        require(bytes(caseId).length > 0, "Case ID cannot be empty");
        require(bytes(reportHash).length > 0, "Report hash cannot be empty");
        require(!incidents[caseId].exists, "Incident case ID already recorded");
        require(riskScore <= 100, "Risk score must be between 0 and 100");

        incidents[caseId] = IncidentRecord({
            caseId: caseId,
            reportHash: reportHash,
            riskCategory: riskCategory,
            riskScore: riskScore,
            timestamp: block.timestamp,
            reporter: msg.sender,
            exists: true
        });

        caseIds.push(caseId);

        emit IncidentRecorded(
            caseId,
            reportHash,
            riskCategory,
            riskScore,
            block.timestamp,
            msg.sender
        );
    }

    /**
     * @notice Verify if a provided report hash matches the tamper-proof on-chain record.
     * @param caseId Unique case identifier to verify
     * @param providedHash Recalculated SHA-256 hash of the local incident record
     * @return isValid True if the provided hash strictly matches the stored hash
     * @return timestamp The time when the original report was anchored on-chain
     * @return storedHash The authentic hash anchored on the blockchain
     * @return riskCategory The category assigned during investigation
     */
    function verifyIncident(
        string calldata caseId,
        string calldata providedHash
    ) external view returns (
        bool isValid,
        uint256 timestamp,
        string memory storedHash,
        string memory riskCategory
    ) {
        require(incidents[caseId].exists, "Incident case ID not found on blockchain");

        IncidentRecord memory record = incidents[caseId];
        bool matchResult = (keccak256(bytes(record.reportHash)) == keccak256(bytes(providedHash)));

        return (matchResult, record.timestamp, record.reportHash, record.riskCategory);
    }

    /**
     * @notice Retrieve full incident audit metadata.
     * @param caseId Unique case identifier
     */
    function getIncident(
        string calldata caseId
    ) external view returns (
        string memory reportHash,
        string memory riskCategory,
        uint256 riskScore,
        uint256 timestamp,
        address reporter
    ) {
        require(incidents[caseId].exists, "Incident case ID not found on blockchain");
        IncidentRecord memory r = incidents[caseId];
        return (r.reportHash, r.riskCategory, r.riskScore, r.timestamp, r.reporter);
    }

    /**
     * @notice Check whether a case exists on-chain.
     */
    function incidentExists(string calldata caseId) external view returns (bool) {
        return incidents[caseId].exists;
    }

    /**
     * @notice Return the total number of recorded incidents.
     */
    function getTotalIncidents() external view returns (uint256) {
        return caseIds.length;
    }

    /**
     * @notice Return all recorded case IDs for auditing and ledger synchronization.
     */
    function getAllCaseIds() external view returns (string[] memory) {
        return caseIds;
    }
}
