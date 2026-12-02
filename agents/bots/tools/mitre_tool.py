# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""
MITRE ATT&CK Lookup Tool

Uses mitreattack-python library to query the MITRE ATT&CK framework.

Installation:
    pip install mitreattack-python

The library automatically downloads ATT&CK data on first use.
Manual download (optional):
    curl -O https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json

Documentation:
    https://mitreattack-python.readthedocs.io/
    https://attack.mitre.org/
"""

import os
import json
import requests
from typing import Optional, Union
from dataclasses import dataclass, field

# Try to import mitreattack-python, provide fallback
try:
    from mitreattack.stix20 import MitreAttackData
    HAS_MITRE_LIB = True
except ImportError:
    HAS_MITRE_LIB = False


@dataclass
class TechniqueResult:
    """Structured MITRE ATT&CK technique result."""
    technique_id: str
    name: str
    description: str
    tactics: list = field(default_factory=list)
    platforms: list = field(default_factory=list)
    detection: Optional[str] = None
    mitigations: list = field(default_factory=list)
    groups: list = field(default_factory=list)
    error: Optional[str] = None

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if v is not None and v != []}

    def __str__(self) -> str:
        if self.error:
            return f"MITRE Lookup Error: {self.error}"

        lines = [
            f"Technique: {self.technique_id} - {self.name}",
            f"Tactics: {', '.join(self.tactics) if self.tactics else 'N/A'}",
            f"Platforms: {', '.join(self.platforms) if self.platforms else 'N/A'}",
            f"Description: {self.description[:400]}{'...' if len(self.description) > 400 else ''}",
        ]

        if self.detection:
            lines.append(f"Detection: {self.detection[:200]}...")

        if self.mitigations:
            lines.append(f"Mitigations: {len(self.mitigations)} available")

        return "\n".join(lines)


@dataclass
class TacticResult:
    """Structured MITRE ATT&CK tactic result."""
    tactic_id: str
    name: str
    description: str
    techniques: list = field(default_factory=list)
    error: Optional[str] = None

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if v is not None and v != []}


class MITRETool:
    """
    Query MITRE ATT&CK framework for techniques, tactics, and threat groups.

    Usage:
        tool = MITRETool()

        # Look up a technique
        result = tool.get_technique("T1059.001")
        print(result)

        # Search techniques
        results = tool.search_techniques("privilege escalation")

        # Get all techniques for a tactic
        tactic = tool.get_tactic("privilege-escalation")
    """

    # ATT&CK STIX data URL
    STIX_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"

    def __init__(self, domain: str = "enterprise-attack", data_path: Optional[str] = None):
        """
        Initialize MITRE ATT&CK tool.

        Args:
            domain: ATT&CK domain ("enterprise-attack", "mobile-attack", "ics-attack")
            data_path: Optional path to STIX JSON file. If not provided, downloads automatically.
        """
        self.domain = domain
        self.data_path = data_path
        self._attack_data = None
        self._stix_data = None

    def _ensure_data(self):
        """Load ATT&CK data, downloading if necessary."""
        if self._attack_data is not None:
            return

        if HAS_MITRE_LIB:
            self._load_with_library()
        else:
            self._load_stix_directly()

    def _load_with_library(self):
        """Load using mitreattack-python library."""
        if self.data_path and os.path.exists(self.data_path):
            self._attack_data = MitreAttackData(self.data_path)
        else:
            # Library handles download automatically
            self._attack_data = MitreAttackData(f"{self.domain}.json")

    def _load_stix_directly(self):
        """Fallback: Load STIX data directly without library."""
        if self.data_path and os.path.exists(self.data_path):
            with open(self.data_path, 'r') as f:
                self._stix_data = json.load(f)
        else:
            # Download STIX data
            cache_path = f"/tmp/{self.domain}.json"
            if os.path.exists(cache_path):
                with open(cache_path, 'r') as f:
                    self._stix_data = json.load(f)
            else:
                response = requests.get(self.STIX_URL, timeout=60)
                response.raise_for_status()
                self._stix_data = response.json()
                # Cache for future use
                with open(cache_path, 'w') as f:
                    json.dump(self._stix_data, f)

    def get_technique(self, technique_id: str) -> TechniqueResult:
        """
        Get details for a specific ATT&CK technique.

        Args:
            technique_id: Technique ID (e.g., "T1059", "T1059.001")

        Returns:
            TechniqueResult with technique details
        """
        technique_id = technique_id.upper().strip()
        if not technique_id.startswith("T"):
            technique_id = f"T{technique_id}"

        self._ensure_data()

        try:
            if HAS_MITRE_LIB and self._attack_data:
                return self._get_technique_with_library(technique_id)
            else:
                return self._get_technique_from_stix(technique_id)
        except Exception as e:
            return TechniqueResult(
                technique_id=technique_id,
                name="",
                description="",
                error=f"Lookup failed: {str(e)}"
            )

    def _get_technique_with_library(self, technique_id: str) -> TechniqueResult:
        """Get technique using mitreattack-python library."""
        technique = self._attack_data.get_object_by_attack_id(
            technique_id,
            "attack-pattern"
        )

        if not technique:
            return TechniqueResult(
                technique_id=technique_id,
                name="",
                description="",
                error=f"Technique {technique_id} not found"
            )

        # Get tactics (kill chain phases)
        tactics = []
        if hasattr(technique, "kill_chain_phases"):
            tactics = [phase.phase_name for phase in technique.kill_chain_phases]

        # Get platforms
        platforms = getattr(technique, "x_mitre_platforms", [])

        # Get detection guidance
        detection = getattr(technique, "x_mitre_detection", None)

        # Get mitigations
        mitigations = []
        try:
            mitigation_objs = self._attack_data.get_mitigations_mitigating_technique(technique.id)
            for m in mitigation_objs[:5]:
                mid = self._attack_data.get_attack_id(m.id)
                mitigations.append({
                    "id": mid,
                    "name": m.name,
                    "description": m.description[:200] + "..." if len(m.description) > 200 else m.description
                })
        except:
            pass

        # Get threat groups using this technique
        groups = []
        try:
            group_objs = self._attack_data.get_groups_using_technique(technique.id)
            for g in group_objs[:5]:
                gid = self._attack_data.get_attack_id(g.id)
                groups.append({"id": gid, "name": g.name})
        except:
            pass

        return TechniqueResult(
            technique_id=technique_id,
            name=technique.name,
            description=technique.description,
            tactics=tactics,
            platforms=platforms,
            detection=detection,
            mitigations=mitigations,
            groups=groups
        )

    def _get_technique_from_stix(self, technique_id: str) -> TechniqueResult:
        """Fallback: Get technique directly from STIX data."""
        for obj in self._stix_data.get("objects", []):
            if obj.get("type") != "attack-pattern":
                continue

            # Check external references for ATT&CK ID
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack" and ref.get("external_id") == technique_id:
                    # Found the technique
                    tactics = [
                        phase.get("phase_name")
                        for phase in obj.get("kill_chain_phases", [])
                    ]

                    return TechniqueResult(
                        technique_id=technique_id,
                        name=obj.get("name", "Unknown"),
                        description=obj.get("description", "No description"),
                        tactics=tactics,
                        platforms=obj.get("x_mitre_platforms", []),
                        detection=obj.get("x_mitre_detection")
                    )

        return TechniqueResult(
            technique_id=technique_id,
            name="",
            description="",
            error=f"Technique {technique_id} not found"
        )

    def search_techniques(self, keyword: str, limit: int = 10) -> list[TechniqueResult]:
        """
        Search techniques by keyword.

        Args:
            keyword: Search term (searches name and description)
            limit: Maximum results to return

        Returns:
            List of matching TechniqueResult objects
        """
        self._ensure_data()
        keyword_lower = keyword.lower()
        results = []

        try:
            if HAS_MITRE_LIB and self._attack_data:
                techniques = self._attack_data.get_techniques()
                for tech in techniques:
                    if (keyword_lower in tech.name.lower() or
                        keyword_lower in tech.description.lower()):

                        attack_id = self._attack_data.get_attack_id(tech.id)
                        tactics = [p.phase_name for p in getattr(tech, "kill_chain_phases", [])]

                        results.append(TechniqueResult(
                            technique_id=attack_id,
                            name=tech.name,
                            description=tech.description[:200] + "...",
                            tactics=tactics
                        ))

                        if len(results) >= limit:
                            break
            else:
                # Fallback to STIX
                for obj in self._stix_data.get("objects", []):
                    if obj.get("type") != "attack-pattern":
                        continue

                    name = obj.get("name", "")
                    desc = obj.get("description", "")

                    if keyword_lower in name.lower() or keyword_lower in desc.lower():
                        attack_id = None
                        for ref in obj.get("external_references", []):
                            if ref.get("source_name") == "mitre-attack":
                                attack_id = ref.get("external_id")
                                break

                        if attack_id:
                            tactics = [p.get("phase_name") for p in obj.get("kill_chain_phases", [])]
                            results.append(TechniqueResult(
                                technique_id=attack_id,
                                name=name,
                                description=desc[:200] + "...",
                                tactics=tactics
                            ))

                        if len(results) >= limit:
                            break

        except Exception as e:
            return [TechniqueResult(
                technique_id="",
                name="",
                description="",
                error=f"Search failed: {str(e)}"
            )]

        return results

    def get_tactic(self, tactic_name: str) -> TacticResult:
        """
        Get all techniques for a specific tactic.

        Args:
            tactic_name: Tactic name or shortname (e.g., "privilege-escalation", "initial-access")

        Returns:
            TacticResult with tactic details and techniques
        """
        tactic_name = tactic_name.lower().replace(" ", "-").replace("_", "-")

        self._ensure_data()

        try:
            if HAS_MITRE_LIB and self._attack_data:
                return self._get_tactic_with_library(tactic_name)
            else:
                return self._get_tactic_from_stix(tactic_name)
        except Exception as e:
            return TacticResult(
                tactic_id="",
                name=tactic_name,
                description="",
                error=f"Lookup failed: {str(e)}"
            )

    def _get_tactic_with_library(self, tactic_name: str) -> TacticResult:
        """Get tactic using library."""
        tactics = self._attack_data.get_tactics()
        tactic = next(
            (t for t in tactics if t.x_mitre_shortname == tactic_name),
            None
        )

        if not tactic:
            return TacticResult(
                tactic_id="",
                name=tactic_name,
                description="",
                error=f"Tactic '{tactic_name}' not found"
            )

        techniques = self._attack_data.get_techniques_by_tactic(tactic.x_mitre_shortname)

        tech_list = []
        for t in techniques[:30]:
            attack_id = self._attack_data.get_attack_id(t.id)
            tech_list.append({"id": attack_id, "name": t.name})

        # Get tactic ID from external references
        tactic_id = ""
        for ref in getattr(tactic, "external_references", []):
            if ref.source_name == "mitre-attack":
                tactic_id = ref.external_id
                break

        return TacticResult(
            tactic_id=tactic_id,
            name=tactic.name,
            description=tactic.description,
            techniques=tech_list
        )

    def _get_tactic_from_stix(self, tactic_name: str) -> TacticResult:
        """Fallback: Get tactic from STIX data."""
        # Find the tactic
        tactic_obj = None
        for obj in self._stix_data.get("objects", []):
            if obj.get("type") == "x-mitre-tactic":
                if obj.get("x_mitre_shortname") == tactic_name:
                    tactic_obj = obj
                    break

        if not tactic_obj:
            return TacticResult(
                tactic_id="",
                name=tactic_name,
                description="",
                error=f"Tactic '{tactic_name}' not found"
            )

        # Find techniques using this tactic
        techniques = []
        for obj in self._stix_data.get("objects", []):
            if obj.get("type") != "attack-pattern":
                continue

            for phase in obj.get("kill_chain_phases", []):
                if phase.get("phase_name") == tactic_name:
                    attack_id = None
                    for ref in obj.get("external_references", []):
                        if ref.get("source_name") == "mitre-attack":
                            attack_id = ref.get("external_id")
                            break

                    if attack_id:
                        techniques.append({
                            "id": attack_id,
                            "name": obj.get("name")
                        })
                    break

        # Get tactic ID
        tactic_id = ""
        for ref in tactic_obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                tactic_id = ref.get("external_id")
                break

        return TacticResult(
            tactic_id=tactic_id,
            name=tactic_obj.get("name", tactic_name),
            description=tactic_obj.get("description", ""),
            techniques=techniques[:30]
        )


# Convenience functions
def mitre_technique(technique_id: str) -> dict:
    """Quick technique lookup."""
    tool = MITRETool()
    result = tool.get_technique(technique_id)
    return result.to_dict()


def mitre_search(keyword: str, limit: int = 10) -> list[dict]:
    """Quick technique search."""
    tool = MITRETool()
    results = tool.search_techniques(keyword, limit)
    return [r.to_dict() for r in results]


if __name__ == "__main__":
    # Test the tool
    tool = MITRETool()

    print("=== MITRE ATT&CK Technique Lookup ===\n")

    test_techniques = ["T1059.001", "T1068", "T1190"]

    for tech_id in test_techniques:
        print(f"Looking up {tech_id}...")
        result = tool.get_technique(tech_id)
        print(result)
        print("-" * 60)

    print("\n=== MITRE ATT&CK Search ===\n")
    results = tool.search_techniques("privilege escalation", limit=3)
    for r in results:
        print(r)
        print("-" * 40)

    print("\n=== MITRE ATT&CK Tactic ===\n")
    tactic = tool.get_tactic("privilege-escalation")
    print(f"Tactic: {tactic.name}")
    print(f"Techniques: {len(tactic.techniques)}")
    for t in tactic.techniques[:5]:
        print(f"  - {t['id']}: {t['name']}")
