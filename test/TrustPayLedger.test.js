const { expect } = require("chai");
const { ethers } = require("hardhat");

describe("TrustPayLedger Smart Contract", function () {
  let ledger;
  let owner;
  let investigator;

  const sampleCaseId = "CASE-2026-001";
  const sampleHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
  const sampleRiskCategory = "HIGH";
  const sampleRiskScore = 85;

  beforeEach(async function () {
    [owner, investigator] = await ethers.getSigners();
    const TrustPayLedger = await ethers.getContractFactory("TrustPayLedger");
    ledger = await TrustPayLedger.deploy();
    await ledger.waitForDeployment();
  });

  it("Should record a valid incident report hash", async function () {
    await expect(
      ledger.connect(investigator).recordIncident(
        sampleCaseId,
        sampleHash,
        sampleRiskCategory,
        sampleRiskScore
      )
    )
      .to.emit(ledger, "IncidentRecorded")
      .withArgs(
        sampleCaseId,
        sampleHash,
        sampleRiskCategory,
        sampleRiskScore,
        await ethers.provider.getBlock("latest").then(b => b.timestamp + 1),
        investigator.address
      );

    const exists = await ledger.incidentExists(sampleCaseId);
    expect(exists).to.be.true;

    const total = await ledger.getTotalIncidents();
    expect(total).to.equal(1);
  });

  it("Should reject duplicate case IDs", async function () {
    await ledger.recordIncident(sampleCaseId, sampleHash, sampleRiskCategory, sampleRiskScore);
    await expect(
      ledger.recordIncident(sampleCaseId, sampleHash, sampleRiskCategory, sampleRiskScore)
    ).to.be.revertedWith("Incident case ID already recorded");
  });

  it("Should verify untampered report hash (VERIFIED)", async function () {
    await ledger.recordIncident(sampleCaseId, sampleHash, sampleRiskCategory, sampleRiskScore);
    const result = await ledger.verifyIncident(sampleCaseId, sampleHash);
    expect(result.isValid).to.be.true;
    expect(result.storedHash).to.equal(sampleHash);
    expect(result.riskCategory).to.equal(sampleRiskCategory);
  });

  it("Should detect tampered hash (TAMPERED / MISMATCH)", async function () {
    await ledger.recordIncident(sampleCaseId, sampleHash, sampleRiskCategory, sampleRiskScore);
    const alteredHash = "fa48c08efdf7cf11e0f31627c2f6d531a78b548b2da5b61faeb805cf9b9215ef";
    const result = await ledger.verifyIncident(sampleCaseId, alteredHash);
    expect(result.isValid).to.be.false;
    expect(result.storedHash).to.equal(sampleHash);
  });

  it("Should reject invalid risk scores exceeding 100", async function () {
    await expect(
      ledger.recordIncident("CASE-ERR", sampleHash, "INVALID", 150)
    ).to.be.revertedWith("Risk score must be between 0 and 100");
  });
});
