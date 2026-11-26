"""
TrustPay Fraud Ring & Mule Network Graph Analysis
Uses NetworkX to analyze cross-case relationships across all SQLite incident records.
Detects coordinated fraud clusters, recycled mule VPAs, and shared device signatures.
"""

import os
import re
from typing import Dict, List, Any
import networkx as nx

import sys
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from core.db import get_all_cases


class MuleNetworkAnalyzer:
    def __init__(self):
        pass

    def build_network_graph(self) -> Dict[str, Any]:
        """
        Extracts entities from all off-chain SQLite cases, constructs an entity graph,
        detects multi-case mule rings, and returns visualization-ready nodes and edges.
        """
        cases = get_all_cases()
        G = nx.Graph()

        # If no cases exist, return empty graph structure
        if not cases:
            return {
                "nodes": [],
                "edges": [],
                "stats": {
                    "total_cases": 0,
                    "unique_vpas": 0,
                    "mule_rings_detected": 0,
                    "total_flagged_amount": 0.0
                },
                "clusters": []
            }

        # Color mapping for risk categories
        risk_colors = {
            "CRITICAL": "#ef4444",
            "HIGH": "#f97316",
            "MEDIUM": "#eab308",
            "LOW": "#10b981"
        }

        unique_vpas = set()
        total_flagged_amount = 0.0

        for c in cases:
            case_id = c["case_id"]
            risk_cat = c.get("risk_category", "MEDIUM")
            risk_score = c.get("risk_score", 50)
            amount = float(c.get("extracted_amount", 0.0))
            vpa = (c.get("beneficiary_vpa") or "").strip().lower()
            features = c.get("features", {})
            user_msg = c.get("user_message", "")

            if risk_cat in ["HIGH", "CRITICAL"]:
                total_flagged_amount += amount

            # 1. Add Case Node
            node_color = risk_colors.get(risk_cat, "#6366f1")
            G.add_node(
                case_id,
                label=f"{case_id}\n[{risk_cat} - {risk_score}]",
                group="case",
                risk=risk_cat,
                score=risk_score,
                amount=amount,
                color=node_color,
                shape="box",
                size=25,
                title=(
                    f"Case: {case_id}<br>"
                    f"Risk: {risk_cat} ({risk_score}/100)<br>"
                    f"Amount: ₹{amount:,.2f}<br>"
                    f"Target VPA: {vpa or 'None'}"
                )
            )

            # 2. Add Beneficiary / Mule VPA Node & Edge
            if vpa and vpa != "unspecified@upi":
                unique_vpas.add(vpa)
                if not G.has_node(vpa):
                    G.add_node(
                        vpa,
                        label=f"{vpa}\n[Mule VPA]",
                        group="vpa",
                        color="#8b5cf6",
                        shape="diamond",
                        size=28,
                        title=f"Mule Beneficiary VPA: {vpa}"
                    )

                G.add_edge(
                    case_id,
                    vpa,
                    label=f"₹{amount:,.0f}" if amount > 0 else "Transfer",
                    relation="TARGET_PAYEE",
                    color="#a78bfa",
                    weight=1.5
                )

            # 3. Add Device / Signature Nodes
            is_new_dev = features.get("is_new_device", 0)
            if is_new_dev:
                # Group by device signature tag
                dev_tag = "DEV_UNVERIFIED_APK" if "apk" in user_msg.lower() or "anydesk" in user_msg.lower() else "DEV_UNKNOWN_AGENT"
                if not G.has_node(dev_tag):
                    G.add_node(
                        dev_tag,
                        label=f"Remote Device\n[{dev_tag}]",
                        group="device",
                        color="#38bdf8",
                        shape="triangle",
                        size=20,
                        title=f"Device/Host Signature: {dev_tag}"
                    )
                G.add_edge(case_id, dev_tag, label="Device Link", relation="INITIATED_FROM", color="#7dd3fc", weight=1.0)

        # 4. Cluster / Connected Component Detection
        components = list(nx.connected_components(G))
        clusters = []
        cluster_idx = 1

        for comp in components:
            case_nodes_in_comp = [n for n in comp if G.nodes[n].get("group") == "case"]
            vpa_nodes_in_comp = [n for n in comp if G.nodes[n].get("group") == "vpa"]

            # A multi-case ring is flagged when >= 2 cases share a node, or a VPA is linked to >= 2 cases
            if len(case_nodes_in_comp) >= 2 or (len(case_nodes_in_comp) >= 1 and len(vpa_nodes_in_comp) >= 1):
                tot_amt = sum(G.nodes[cid].get("amount", 0.0) for cid in case_nodes_in_comp)
                max_score = max((G.nodes[cid].get("score", 0) for cid in case_nodes_in_comp), default=0)
                highest_risk = "CRITICAL" if max_score >= 80 else ("HIGH" if max_score >= 55 else "MEDIUM")

                primary_entity = vpa_nodes_in_comp[0] if vpa_nodes_in_comp else case_nodes_in_comp[0]

                clusters.append({
                    "cluster_id": f"RING-{cluster_idx:02d}",
                    "primary_entity": primary_entity,
                    "entity_type": "Mule VPA Account" if vpa_nodes_in_comp else "Shared Device / IP",
                    "linked_case_ids": case_nodes_in_comp,
                    "case_count": len(case_nodes_in_comp),
                    "total_attempted_fraud": round(tot_amt, 2),
                    "max_risk_score": max_score,
                    "risk_severity": highest_risk
                })
                cluster_idx += 1

        # Format nodes and edges for vis-network
        nodes_export = []
        for n, data in G.nodes(data=True):
            nodes_export.append({
                "id": n,
                "label": data.get("label", n),
                "group": data.get("group", "default"),
                "color": data.get("color", "#94a3b8"),
                "shape": data.get("shape", "dot"),
                "size": data.get("size", 20),
                "title": data.get("title", n)
            })

        edges_export = []
        for u, v, data in G.edges(data=True):
            edges_export.append({
                "from": u,
                "to": v,
                "label": data.get("label", ""),
                "color": data.get("color", "#64748b"),
                "relation": data.get("relation", "LINKED")
            })

        return {
            "nodes": nodes_export,
            "edges": edges_export,
            "stats": {
                "total_cases": len(cases),
                "unique_vpas": len(unique_vpas),
                "mule_rings_detected": len([c for c in clusters if c["case_count"] >= 2]),
                "total_flagged_amount": round(total_flagged_amount, 2)
            },
            "clusters": clusters
        }


_analyzer_instance = None

def get_network_analyzer() -> MuleNetworkAnalyzer:
    global _analyzer_instance
    if _analyzer_instance is None:
        _analyzer_instance = MuleNetworkAnalyzer()
    return _analyzer_instance


if __name__ == "__main__":
    analyzer = get_network_analyzer()
    data = analyzer.build_network_graph()
    print("Mule Network Stats:", data["stats"])
    print("Detected Clusters Count:", len(data["clusters"]))
    print("Nodes:", len(data["nodes"]), "| Edges:", len(data["edges"]))
