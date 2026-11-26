const hre = require("hardhat");
const fs = require("fs");
const path = require("path");

async function main() {
  console.log("=================================================");
  console.log("   TrustPay: Deploying Smart Contract to Ledger  ");
  console.log("=================================================");

  const [deployer] = await hre.ethers.getSigners();
  console.log(`Deploying from account: ${deployer.address}`);

  const balance = await hre.ethers.provider.getBalance(deployer.address);
  console.log(`Deployer balance: ${hre.ethers.formatEther(balance)} ETH`);

  const TrustPayLedger = await hre.ethers.getContractFactory("TrustPayLedger");
  const ledger = await TrustPayLedger.deploy();
  await ledger.waitForDeployment();

  const contractAddress = await ledger.getAddress();
  console.log(`\n>>> TrustPayLedger deployed successfully at: ${contractAddress}`);

  // Extract ABI from artifacts
  const artifactPath = path.join(__dirname, "../artifacts/contracts/TrustPayLedger.sol/TrustPayLedger.json");
  let abi = [];
  if (fs.existsSync(artifactPath)) {
    const artifact = JSON.parse(fs.readFileSync(artifactPath, "utf8"));
    abi = artifact.abi;
  }

  // Write contract info for Python Web3.py backend
  const contractInfo = {
    address: contractAddress,
    network: hre.network.name,
    chainId: (await hre.ethers.provider.getNetwork()).chainId.toString(),
    deployer: deployer.address,
    deployedAt: new Date().toISOString(),
    abi: abi
  };

  const outputPath = path.join(__dirname, "../core/contract_info.json");
  fs.writeFileSync(outputPath, JSON.stringify(contractInfo, null, 2));
  console.log(`>>> Contract info and ABI written to: ${outputPath}`);
  console.log("=================================================\n");
}

main()
  .then(() => process.exit(0))
  .catch((error) => {
    console.error("Deployment failed:", error);
    process.exit(1);
  });
