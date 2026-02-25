"""Pydantic V2 schemas and enums for the CTI attack-graph data model."""

from __future__ import annotations

from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class EntityType(str, Enum):
    """Classification of entities in the cyber-threat domain."""

    THREAT_ACTOR = "ThreatActor"
    ACTION = "Action"
    MALWARE = "Malware"
    VULNERABILITY = "Vulnerability"
    INFRASTRUCTURE = "Infrastructure"
    TARGET = "Target"


class AttackNode(BaseModel):
    """A single entity extracted from the threat report."""

    node_id: str = Field(
        ...,
        description="Short, unique snake_case identifier (e.g. 'actor_apt29', 'malware_cobalt').",
    )
    entity_type: EntityType = Field(
        ...,
        description="High-level category of the entity.",
    )
    label: str = Field(
        ...,
        description="Short display name, 1-4 words max (e.g. 'APT29', 'Cobalt Strike', 'CVE-2021-40444').",
    )
    description: str = Field(
        ...,
        description="One-sentence description of what this entity is or does.",
    )
    mitre_tactic: Optional[str] = Field(
        default=None,
        description="MITRE ATT&CK tactic ID if applicable (e.g. 'TA0001').",
    )


class AttackEdge(BaseModel):
    """A directed relationship between two AttackNodes."""

    source_id: str = Field(
        ...,
        description="node_id of the source node.",
    )
    target_id: str = Field(
        ...,
        description="node_id of the target node.",
    )
    relation: str = Field(
        ...,
        description=(
            "Verb or short phrase: uses, targets, downloads, deploys, exploits, "
            "communicates_with, drops, delivers, forges, impersonates, delivers_via, "
            "exfiltrates_to, etc."
        ),
    )


class AttackGraph(BaseModel):
    """Complete attack-flow knowledge graph extracted from a threat report."""

    nodes: list[AttackNode] = Field(
        ...,
        description="All entities mentioned in the report.",
    )
    edges: list[AttackEdge] = Field(
        ...,
        description="All relationships between the entities.",
    )
