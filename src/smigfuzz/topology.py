from __future__ import annotations

import hashlib
import json
import re
import xml.etree.ElementTree as ET
from typing import Any


def _text(element: ET.Element, default: str = "") -> str:
    return (element.text or default).strip()


TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _sorted_unique(values: list[str]) -> list[str]:
    return sorted({value for value in values if value})


class TopologyAnalyzer:
    """Extracts a lightweight interaction manifest from SDF content."""

    def analyze(self, sdf_content: str) -> dict[str, Any]:
        try:
            root = ET.fromstring(sdf_content)
        except ET.ParseError as exc:
            return {
                "parse_error": str(exc),
                "worlds": [],
                "models": [],
                "plugins": [],
                "sensors": [],
                "joints": [],
                "mimic_edges": [],
                "physics": [],
                "interaction_edges": [],
                "motifs": [],
                "keywords": [],
                "signature": "parse-error",
            }

        manifest: dict[str, Any] = {
            "worlds": [],
            "models": [],
            "plugins": [],
            "sensors": [],
            "joints": [],
            "mimic_edges": [],
            "physics": [],
            "interaction_edges": [],
            "motifs": [],
            "keywords": [],
        }

        for world in root.findall(".//world"):
            manifest["worlds"].append(world.get("name", "world"))

        for model in root.findall(".//model"):
            manifest["models"].append(model.get("name", "model"))

        for physics in root.findall(".//physics"):
            manifest["physics"].append(
                {
                    "name": physics.get("name", ""),
                    "type": physics.get("type", ""),
                }
            )

        for plugin in root.findall(".//plugin"):
            manifest["plugins"].append(
                {
                    "name": plugin.get("name", ""),
                    "filename": plugin.get("filename", ""),
                }
            )

        for sensor in root.findall(".//sensor"):
            manifest["sensors"].append(
                {
                    "name": sensor.get("name", ""),
                    "type": sensor.get("type", ""),
                }
            )

        for joint in root.findall(".//joint"):
            joint_entry = {
                "name": joint.get("name", ""),
                "type": joint.get("type", ""),
                "parent": _text(joint.find("parent")),
                "child": _text(joint.find("child")),
            }

            mimic = joint.find(".//mimic")
            if mimic is not None:
                edge = {
                    "source_joint": joint.get("name", ""),
                    "target_joint": mimic.get("joint", ""),
                    "axis": mimic.get("axis", ""),
                }
                manifest["mimic_edges"].append(edge)
                joint_entry["mimic"] = edge

            manifest["joints"].append(joint_entry)

        signature_payload = {
            "plugins": sorted(
                f"{item['name']}::{item['filename']}" for item in manifest["plugins"]
            ),
            "sensors": sorted(
                f"{item['name']}::{item['type']}" for item in manifest["sensors"]
            ),
            "joints": sorted(
                f"{item['name']}::{item['type']}::{item['parent']}->{item['child']}"
                for item in manifest["joints"]
            ),
            "mimic_edges": sorted(
                f"{item['source_joint']}->{item['target_joint']}::{item['axis']}"
                for item in manifest["mimic_edges"]
            ),
            "physics": sorted(
                f"{item['name']}::{item['type']}" for item in manifest["physics"]
            ),
        }

        interaction_edges = self._build_interaction_edges(manifest)
        keywords = self._build_keywords(manifest)
        manifest["interaction_edges"] = sorted(interaction_edges)
        manifest["motifs"] = sorted(
            edge.split("::", 1)[1]
            for edge in interaction_edges
            if edge.startswith("motif::")
        )
        manifest["keywords"] = keywords
        manifest["signature"] = hashlib.sha1(
            json.dumps(
                {
                    "scene": signature_payload,
                    "interaction_edges": manifest["interaction_edges"],
                },
                sort_keys=True,
            ).encode("utf-8")
        ).hexdigest()[:12]
        return manifest

    @staticmethod
    def _build_interaction_edges(manifest: dict[str, Any]) -> set[str]:
        edges: set[str] = set()

        for physics in manifest["physics"]:
            if physics["type"]:
                edges.add(f"physics::{physics['type']}")

        system_names: list[str] = []
        for plugin in manifest["plugins"]:
            if plugin["name"]:
                edges.add(f"system::{plugin['name']}")
                system_names.append(plugin["name"])
            if plugin["filename"]:
                edges.add(f"system_file::{plugin['filename']}")

        for sensor in manifest["sensors"]:
            if sensor["type"]:
                edges.add(f"sensor::{sensor['type']}")
            if sensor["name"]:
                edges.add(f"sensor_name::{sensor['name']}")

        for joint in manifest["joints"]:
            if joint["type"]:
                edges.add(f"joint::{joint['type']}")
            if joint["parent"] or joint["child"]:
                edges.add(
                    f"joint_link::{joint['type']}::{joint['parent']}->{joint['child']}"
                )

        if manifest["mimic_edges"]:
            edges.add("motif::mimic_dependency")
            for mimic in manifest["mimic_edges"]:
                edges.add(
                    "mimic::"
                    f"{mimic['source_joint']}->{mimic['target_joint']}::{mimic['axis']}"
                )

        sorted_systems = sorted(system_names)
        for index, left in enumerate(sorted_systems):
            for right in sorted_systems[index + 1:]:
                edges.add(f"system_pair::{left}|{right}")

        return edges

    @staticmethod
    def _build_keywords(manifest: dict[str, Any]) -> list[str]:
        raw_values: list[str] = []
        for key in ("worlds", "models"):
            raw_values.extend(str(item) for item in manifest[key])

        for collection_name in ("plugins", "sensors", "joints", "mimic_edges", "physics"):
            for item in manifest[collection_name]:
                raw_values.extend(str(value) for value in item.values())

        raw_values.extend(manifest.get("interaction_edges", []))
        tokens: list[str] = []
        for value in raw_values:
            tokens.extend(token.lower() for token in TOKEN_RE.findall(value))
        return _sorted_unique(tokens)
