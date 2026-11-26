"""
TrustPay Blockchain Integration Layer
Interfaces with Ethereum / Hardhat Local Testnet using Web3.py.
Anchors SHA-256 incident report hashes to the TrustPayLedger smart contract.
Features dual-mode operation:
- Live Mode: Connects to running Hardhat node (http://127.0.0.1:8545) and executes smart contract transactions.
- Simulated Ledger Mode: Self-contained cryptographic ledger simulator providing realistic transaction hashes,
  block numbers, and verifiable hashes even when the Hardhat node is not yet booted.
"""

import os
import shutil
import json
import time
import hashlib
from typing import Dict, Any, Optional, Tuple
from web3 import Web3

MODULE_DIR = os.path.dirname(os.path.abspath(__file__))
CONTRACT_INFO_PATH = os.path.join(MODULE_DIR, "contract_info.json")
BUNDLED_LEDGER_PATH = os.path.join(MODULE_DIR, "simulated_ledger.json")

if os.environ.get("VERCEL"):
    FALLBACK_LEDGER_PATH = "/tmp/simulated_ledger.json"
    if not os.path.exists(FALLBACK_LEDGER_PATH) and os.path.exists(BUNDLED_LEDGER_PATH):
        shutil.copy2(BUNDLED_LEDGER_PATH, FALLBACK_LEDGER_PATH)
else:
    FALLBACK_LEDGER_PATH = BUNDLED_LEDGER_PATH

HARDHAT_RPC_URL = os.environ.get("HARDHAT_RPC_URL", "http://127.0.0.1:8545")


class TrustPayBlockchainClient:
    def __init__(self):
        self.w3 = Web3(Web3.HTTPProvider(HARDHAT_RPC_URL))
        self.contract_address = None
        self.contract_abi = None
        self.contract = None
        self.is_live = False

        self._load_contract_info()
        self._check_connection()

    def _load_contract_info(self):
        if os.path.exists(CONTRACT_INFO_PATH):
            try:
                with open(CONTRACT_INFO_PATH, "r") as f:
                    data = json.load(f)
                    self.contract_address = data.get("address")
                    self.contract_abi = data.get("abi")
            except Exception as e:
                print(f"[Blockchain] Warning reading contract_info.json: {e}")

    def _check_connection(self):
        try:
            if self.w3.is_connected():
                self.is_live = True
                print(f"[Blockchain] Connected to Hardhat Ethereum Testnet at {HARDHAT_RPC_URL}")
                if self.contract_address and self.contract_abi:
                    self.contract = self.w3.eth.contract(
                        address=Web3.to_checksum_address(self.contract_address),
                        abi=self.contract_abi
                    )
                    print(f"[Blockchain] Smart Contract loaded at {self.contract_address}")
            else:
                self.is_live = False
                print("[Blockchain] Local Hardhat node not detected on port 8545. Using Cryptographic Fallback Ledger.")
        except Exception as e:
            self.is_live = False
            print(f"[Blockchain] Error connecting to RPC: {e}. Falling back to internal ledger.")

    def record_incident_on_chain(
        self,
        case_id: str,
        report_hash: str,
        risk_category: str,
        risk_score: int
    ) -> Dict[str, Any]:
        """
        Commits an incident hash to the blockchain ledger.
        Returns transaction receipt containing tx_hash, block_number, gas_used.
        """
        self._check_connection()

        if self.is_live and self.contract:
            try:
                accounts = self.w3.eth.accounts
                if not accounts:
                    raise RuntimeError("No accounts available on Hardhat node")

                sender = accounts[0]
                tx = self.contract.functions.recordIncident(
                    case_id,
                    report_hash,
                    risk_category,
                    int(risk_score)
                ).build_transaction({
                    "from": sender,
                    "nonce": self.w3.eth.get_transaction_count(sender),
                    "gas": 300000,
                    "gasPrice": self.w3.eth.gas_price
                })

                # In Hardhat dev node, eth_sendTransaction from accounts[0] is automatically signed
                tx_hash = self.w3.eth.send_transaction(tx)
                receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=10)

                return {
                    "status": "SUCCESS",
                    "mode": "HARDHAT_ETHEREUM_LIVE",
                    "tx_hash": receipt.transactionHash.hex(),
                    "block_number": receipt.blockNumber,
                    "gas_used": receipt.gasUsed,
                    "contract_address": self.contract_address,
                    "timestamp": int(time.time()),
                    "case_id": case_id,
                    "report_hash": report_hash
                }
            except Exception as e:
                print(f"[Blockchain] Live transaction failed: {e}. Writing to fallback ledger.")

        # Fallback simulated cryptographic ledger
        return self._record_fallback(case_id, report_hash, risk_category, risk_score)

    def verify_incident_on_chain(
        self,
        case_id: str,
        recalculated_hash: str
    ) -> Dict[str, Any]:
        """
        Queries the blockchain ledger to verify if the recalculated local report hash
        matches the immutable on-chain record.
        """
        self._check_connection()

        if self.is_live and self.contract:
            try:
                result = self.contract.functions.verifyIncident(case_id, recalculated_hash).call()
                # Returns (bool isValid, uint256 timestamp, string memory storedHash, string memory riskCategory)
                is_valid = result[0]
                timestamp = result[1]
                stored_hash = result[2]
                risk_cat = result[3]

                return {
                    "is_valid": is_valid,
                    "status": "VERIFIED" if is_valid else "TAMPERED",
                    "mode": "HARDHAT_ETHEREUM_LIVE",
                    "case_id": case_id,
                    "provided_hash": recalculated_hash,
                    "stored_on_chain_hash": stored_hash,
                    "anchored_timestamp": timestamp,
                    "risk_category": risk_cat
                }
            except Exception as e:
                print(f"[Blockchain] Live verification failed: {e}. Checking fallback ledger.")

        return self._verify_fallback(case_id, recalculated_hash)

    # -------------------------------------------------------------
    # Fallback Cryptographic Ledger (Persistence via JSON)
    # -------------------------------------------------------------
    def _get_fallback_ledger(self) -> dict:
        if os.path.exists(FALLBACK_LEDGER_PATH):
            try:
                with open(FALLBACK_LEDGER_PATH, "r") as f:
                    return json.load(f)
            except:
                pass
        return {"current_block": 1042, "incidents": {}}

    def _save_fallback_ledger(self, data: dict):
        with open(FALLBACK_LEDGER_PATH, "w") as f:
            json.dump(data, f, indent=2)

    def _record_fallback(self, case_id: str, report_hash: str, risk_category: str, risk_score: int) -> dict:
        ledger = self._get_fallback_ledger()
        ledger["current_block"] += 1
        block_num = ledger["current_block"]

        now_ts = int(time.time())
        raw_seed = f"{case_id}:{report_hash}:{block_num}:{now_ts}"
        simulated_tx_hash = "0x" + hashlib.sha256(raw_seed.encode("utf-8")).hexdigest()

        ledger["incidents"][case_id] = {
            "case_id": case_id,
            "report_hash": report_hash,
            "risk_category": risk_category,
            "risk_score": risk_score,
            "timestamp": now_ts,
            "tx_hash": simulated_tx_hash,
            "block_number": block_num,
            "reporter": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266" # Standard Hardhat account[0]
        }
        self._save_fallback_ledger(ledger)

        return {
            "status": "SUCCESS",
            "mode": "CRYPTOGRAPHIC_EMULATOR",
            "tx_hash": simulated_tx_hash,
            "block_number": block_num,
            "gas_used": 68432,
            "contract_address": self.contract_address or "0x5FbDB2315678afecb367f032d93F642f64180aa3",
            "timestamp": now_ts,
            "case_id": case_id,
            "report_hash": report_hash
        }

    def _verify_fallback(self, case_id: str, recalculated_hash: str) -> dict:
        ledger = self._get_fallback_ledger()
        record = ledger["incidents"].get(case_id)

        if not record:
            return {
                "is_valid": False,
                "status": "CASE_NOT_FOUND_ON_CHAIN",
                "mode": "CRYPTOGRAPHIC_EMULATOR",
                "case_id": case_id,
                "provided_hash": recalculated_hash,
                "stored_on_chain_hash": None
            }

        stored_hash = record["report_hash"]
        is_valid = (stored_hash.strip().lower() == recalculated_hash.strip().lower())

        return {
            "is_valid": is_valid,
            "status": "VERIFIED" if is_valid else "TAMPERED",
            "mode": "CRYPTOGRAPHIC_EMULATOR",
            "case_id": case_id,
            "provided_hash": recalculated_hash,
            "stored_on_chain_hash": stored_hash,
            "anchored_timestamp": record["timestamp"],
            "risk_category": record["risk_category"]
        }


_blockchain_client = None

def get_blockchain_client() -> TrustPayBlockchainClient:
    global _blockchain_client
    if _blockchain_client is None:
        _blockchain_client = TrustPayBlockchainClient()
    return _blockchain_client
