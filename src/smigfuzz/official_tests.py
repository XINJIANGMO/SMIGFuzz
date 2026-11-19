from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .topology import TopologyAnalyzer


LOGGER = logging.getLogger("smigfuzz.official_tests")
SCENE_LITERAL_RE = re.compile(r'["\']([^"\']+\.(?:sdf|world))["\']')
SYSTEM_NAME_RE = re.compile(r"gz::sim::systems::[A-Za-z0-9_]+")
TOPIC_RE = re.compile(r"/world/[^\"'\s]+/[A-Za-z0-9_/-]+")
COMPONENT_RE = re.compile(r"components::([A-Za-z0-9_]+)")
ASSERTION_LINE_RE = re.compile(r"\b(?:EXPECT|ASSERT)_[A-Z0-9_]+")
SERVICE_TOKEN_RE = re.compile(r"/[A-Za-z0-9_./-]+")
INSTANCE_SUFFIX_RE = re.compile(r"(?:[_-]?\d+)+$")
INLINE_INSTANCE_RE = re.compile(r"(?<=\D)\d+(?=_)")


@dataclass(slots=True)
class TestReference:
    path: Path
    kind: str
    referenced_scenes: list[str]
    covered_interactions: set[str]
    keywords: set[str]
    behavior_tokens: set[str]

    def to_summary(self) -> dict[str, Any]:
        return {
            "path": str(self.path),
            "kind": self.kind,
            "referenced_scenes": self.referenced_scenes,
            "covered_interactions": sorted(self.covered_interactions),
            "behavior_tokens": sorted(self.behavior_tokens),
        }


class OfficialTestAnalyzer:
    """Compare a scene topology against official unit / integration test coverage."""

    def __init__(self, source_root: Path, topology: TopologyAnalyzer | None = None) -> None:
        self.source_root = source_root
        self.topology = topology or TopologyAnalyzer()
        self._scene_index = self._build_scene_index()
        self._test_references = self._build_test_references()

    @property
    def references(self) -> tuple[TestReference, ...]:
        return tuple(self._test_references)

    def compare_scene(
        self,
        scene_name: str,
        scene_content: str,
        top_n: int = 12,
    ) -> dict[str, Any]:
        manifest = self.topology.analyze(scene_content)
        scene_edges = set(manifest.get("interaction_edges", []))
        scene_keywords = set(manifest.get("keywords", []))
        scene_keywords.add(Path(scene_name).stem.lower())
        scene_behavior_tokens = self._derive_scene_behavior_tokens(scene_name, scene_content, manifest)

        ranked: list[tuple[int, TestReference]] = []
        for reference in self._test_references:
            score = self._score_reference(
                scene_name,
                scene_edges,
                scene_keywords,
                scene_behavior_tokens,
                reference,
            )
            if score > 0:
                ranked.append((score, reference))

        ranked.sort(key=lambda item: (-item[0], str(item[1].path)))
        relevant = ranked[:top_n]

        covered_edges: set[str] = set()
        covered_behaviors: set[str] = set()
        for _, reference in relevant:
            covered_edges.update(reference.covered_interactions)
            covered_behaviors.update(reference.behavior_tokens)

        blind_spots = sorted(scene_edges - covered_edges)
        behavior_blind_spots = sorted(scene_behavior_tokens - covered_behaviors)
        suggestions = self._suggest_enhancements(
            manifest,
            covered_edges,
            blind_spots,
            behavior_blind_spots=behavior_blind_spots,
        )

        return {
            "scene_name": scene_name,
            "scene_signature": manifest.get("signature", ""),
            "scene_edges": sorted(scene_edges),
            "scene_keywords": sorted(scene_keywords),
            "scene_behavior_tokens": sorted(scene_behavior_tokens),
            "relevant_tests": [
                {
                    "score": score,
                    **reference.to_summary(),
                }
                for score, reference in relevant
            ],
            "covered_edges": sorted(covered_edges),
            "blind_spots": blind_spots,
            "covered_behavior_tokens": sorted(covered_behaviors),
            "behavior_blind_spots": behavior_blind_spots,
            "suggested_enhancements": suggestions,
        }

    def _build_scene_index(self) -> dict[str, list[Path]]:
        index: dict[str, list[Path]] = {}
        if not self.source_root.exists():
            return index

        for path in self.source_root.rglob("*"):
            if not path.is_file():
                continue
            if path.suffix not in {".sdf", ".world"}:
                continue
            index.setdefault(path.name, []).append(path)
        return index

    def _build_test_references(self) -> list[TestReference]:
        references: list[TestReference] = []
        if not self.source_root.exists():
            return references

        for path in self.source_root.rglob("*"):
            if not path.is_file():
                continue
            if not self._is_test_file(path):
                continue
            references.append(self._extract_test_reference(path))

        LOGGER.info("Indexed %s official test files from %s", len(references), self.source_root)
        return references

    @staticmethod
    def _is_test_file(path: Path) -> bool:
        text_path = str(path)
        if "/test/" not in text_path and "/tests/" not in text_path and "_TEST" not in path.name:
            return False
        return path.suffix in {".cc", ".cpp", ".c", ".hh", ".hpp", ".py"}

    def _extract_test_reference(self, path: Path) -> TestReference:
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            content = ""

        referenced_scene_paths = self._resolve_scene_literals(content)
        covered_interactions = self._extract_api_interactions(content)
        behavior_tokens = self._extract_behavior_tokens(content)
        keywords = set(self._tokenize(path.stem))
        referenced_scene_names = [scene_path.name for scene_path in referenced_scene_paths]

        for scene_path in referenced_scene_paths:
            try:
                scene_content = scene_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            scene_manifest = self.topology.analyze(scene_content)
            covered_interactions.update(scene_manifest.get("interaction_edges", []))
            keywords.update(scene_manifest.get("keywords", []))
            keywords.add(scene_path.stem.lower())
            behavior_tokens.update(self._derive_scene_behavior_tokens(scene_path.name, scene_content, scene_manifest))

        for system_name in SYSTEM_NAME_RE.findall(content):
            covered_interactions.add(f"system::{system_name}")
            keywords.update(self._tokenize(system_name))
            behavior_tokens.update(self._tokenize(system_name))

        kind = "integration" if "integration" in str(path).lower() or "INTEGRATION" in path.name else "unit"
        if "benchmark" in str(path).lower() or "performance" in str(path).lower():
            kind = "performance"

        return TestReference(
            path=path,
            kind=kind,
            referenced_scenes=sorted(set(referenced_scene_names)),
            covered_interactions=covered_interactions,
            keywords=keywords,
            behavior_tokens=behavior_tokens,
        )

    def _resolve_scene_literals(self, content: str) -> list[Path]:
        resolved: list[Path] = []
        seen: set[Path] = set()
        for literal in SCENE_LITERAL_RE.findall(content):
            candidate = self._scene_candidates(literal)
            for path in candidate:
                if path in seen:
                    continue
                seen.add(path)
                resolved.append(path)
        return resolved

    def _scene_candidates(self, literal: str) -> list[Path]:
        literal_path = Path(literal)
        candidates: list[Path] = []
        if not literal_path.is_absolute():
            direct = self.source_root / literal_path
            if direct.exists():
                candidates.append(direct)
            if "test" in literal_path.parts:
                maybe = self.source_root / literal_path
                if maybe.exists():
                    candidates.append(maybe)
        if literal_path.name in self._scene_index:
            candidates.extend(self._scene_index[literal_path.name])

        unique: list[Path] = []
        seen: set[Path] = set()
        for candidate in candidates:
            if candidate in seen:
                continue
            seen.add(candidate)
            unique.append(candidate)
        return unique

    @staticmethod
    def _extract_api_interactions(content: str) -> set[str]:
        interactions: set[str] = set()

        if "TestFixture" in content:
            interactions.add("harness::test_fixture")
        if "ServerConfig" in content:
            interactions.add("harness::server_config")
        if ".Run(" in content or "Server()->Run(" in content:
            interactions.add("action::step_simulation")
        if "transport::Node" in content or ".Request(" in content or "Node node" in content:
            interactions.add("transport::request")
        if "RequestRemoveEntity" in content or "RemoveModel(" in content or "/remove" in content:
            interactions.add("action::remove_entity")
        if "SetPhysicsEngine" in content or "--physics-engine" in content:
            interactions.add("action::physics_engine_switch")

        for topic in TOPIC_RE.findall(content):
            interactions.add(f"topic::{topic}")

        for system_name in SYSTEM_NAME_RE.findall(content):
            interactions.add(f"system::{system_name}")

        if "mimic" in content.lower():
            interactions.add("motif::mimic_dependency")

        return interactions

    @staticmethod
    def _extract_behavior_tokens(content: str) -> set[str]:
        lines = content.splitlines()
        behavior_lines: list[str] = []
        anchors = (
            "Subscribe(",
            "Advertise<",
            "Request(",
            "EntityByComponents",
            "Each<",
            "OnPreUpdate",
            "OnPostUpdate",
            "Run(",
            "SetSdfFile",
            "ServerConfig",
        )

        for index, line in enumerate(lines):
            if ASSERTION_LINE_RE.search(line) or any(anchor in line for anchor in anchors):
                start = max(0, index - 1)
                end = min(len(lines), index + 2)
                behavior_lines.extend(lines[start:end])

        combined = "\n".join(behavior_lines)
        tokens = set(OfficialTestAnalyzer._tokenize(combined))
        for component_name in COMPONENT_RE.findall(combined):
            tokens.update(OfficialTestAnalyzer._tokenize(component_name))
        for system_name in SYSTEM_NAME_RE.findall(combined):
            tokens.update(OfficialTestAnalyzer._tokenize(system_name))
        for topic in SERVICE_TOKEN_RE.findall(combined):
            if len(topic) > 4:
                tokens.update(OfficialTestAnalyzer._tokenize(topic))
        return OfficialTestAnalyzer._normalize_behavior_tokens(tokens)

    @staticmethod
    def _derive_scene_behavior_tokens(
        scene_name: str,
        scene_content: str,
        scene_manifest: dict[str, Any],
    ) -> set[str]:
        tokens: set[str] = set()
        tokens.update(OfficialTestAnalyzer._tokenize(Path(scene_name).stem))
        for item in scene_manifest.get("keywords", []):
            if isinstance(item, str):
                tokens.update(OfficialTestAnalyzer._tokenize(item))

        for plugin in scene_manifest.get("plugins", []):
            if isinstance(plugin, dict):
                for value in (plugin.get("name", ""), plugin.get("filename", "")):
                    tokens.update(OfficialTestAnalyzer._tokenize(str(value)))

        for sensor in scene_manifest.get("sensors", []):
            if isinstance(sensor, dict):
                for value in (sensor.get("name", ""), sensor.get("type", "")):
                    tokens.update(OfficialTestAnalyzer._tokenize(str(value)))

        for joint in scene_manifest.get("joints", []):
            if isinstance(joint, dict):
                for value in (joint.get("name", ""), joint.get("type", ""), joint.get("parent", ""), joint.get("child", "")):
                    tokens.update(OfficialTestAnalyzer._tokenize(str(value)))

        for topic in SERVICE_TOKEN_RE.findall(scene_content):
            if len(topic) > 4:
                tokens.update(OfficialTestAnalyzer._tokenize(topic))

        return OfficialTestAnalyzer._normalize_behavior_tokens(tokens)

    @staticmethod
    def _normalize_behavior_tokens(tokens: set[str]) -> set[str]:
        normalized: set[str] = set()
        for token in tokens:
            if not token:
                continue
            base = INLINE_INSTANCE_RE.sub("", token.lower())
            base = INSTANCE_SUFFIX_RE.sub("", base)
            base = re.sub(r"_+", "_", base).strip("_-")
            if len(base) <= 2:
                continue
            normalized.add(base)
        return normalized

    @staticmethod
    def _tokenize(value: str) -> list[str]:
        return re.findall(r"[A-Za-z_][A-Za-z0-9_]*", value.lower())

    def _score_reference(
        self,
        scene_name: str,
        scene_edges: set[str],
        scene_keywords: set[str],
        scene_behavior_tokens: set[str],
        reference: TestReference,
    ) -> int:
        score = 0
        basename = Path(scene_name).name
        stem = Path(scene_name).stem.lower()

        if basename in reference.referenced_scenes:
            score += 20
        if stem in reference.keywords:
            score += 8

        edge_overlap = len(scene_edges & reference.covered_interactions)
        keyword_overlap = len(scene_keywords & reference.keywords)
        behavior_overlap = len(scene_behavior_tokens & reference.behavior_tokens)
        score += edge_overlap * 3
        score += keyword_overlap
        score += behavior_overlap * 2

        return score

    @staticmethod
    def _suggest_enhancements(
        scene_manifest: dict[str, Any],
        covered_edges: set[str],
        blind_spots: list[str],
        behavior_blind_spots: list[str] | None = None,
    ) -> list[dict[str, str]]:
        systems = set()
        for edge in scene_manifest.get("interaction_edges", []):
            if edge.startswith("system::"):
                systems.add(edge.split("::", 1)[1])

        suggestions: list[dict[str, str]] = []
        blind_spot_set = set(blind_spots)
        behavior_blind_spot_set = set(behavior_blind_spots or [])

        if "motif::mimic_dependency" in blind_spot_set:
            suggestions.append(
                {
                    "kind": "integration",
                    "title": "Add lifecycle stress test for mimic dependency",
                    "summary": (
                        "Load the mimic world with TestFixture, step the simulation,"
                        " remove the parent or source entity through transport, then"
                        " continue stepping to check for stale mimic constraints."
                    ),
                }
            )

        if "system::gz::sim::systems::TriggeredPublisher" in blind_spot_set:
            suggestions.append(
                {
                    "kind": "integration",
                    "title": "Exercise TriggeredPublisher through topic-trigger chains",
                    "summary": (
                        "Create a world test that publishes the trigger topic, verifies"
                        " the output action, and mutates matcher payloads or chained"
                        " publishers while the server is running."
                    ),
                }
            )

        if "system::gz::sim::systems::LogicalAudioSensorPlugin" in blind_spot_set:
            suggestions.append(
                {
                    "kind": "integration",
                    "title": "Promote logical audio checks from math-only to world integration",
                    "summary": (
                        "Use the logical audio example world in TestFixture, vary"
                        " attenuation radius and volume thresholds, and assert source /"
                        " microphone detection transitions across multiple steps."
                    ),
                }
            )

        if "system::gz::sim::systems::PerformerDetector" in blind_spot_set:
            suggestions.append(
                {
                    "kind": "integration",
                    "title": "Add performer boundary crossing test",
                    "summary": (
                        "Drive an actor or performer through the detector region and"
                        " assert enter / leave events rather than only static setup."
                    ),
                }
            )

        if "system::gz::sim::systems::Buoyancy" in blind_spot_set:
            suggestions.append(
                {
                    "kind": "integration",
                    "title": "Add graded buoyancy perturbation coverage",
                    "summary": (
                        "Load a buoyancy world and mutate density / volume related"
                        " parameters during stepping to exercise multi-body fluid"
                        " interactions under non-default settings."
                    ),
                }
            )

        if "system::gz::sim::systems::DiffDrive" in blind_spot_set:
            suggestions.append(
                {
                    "kind": "integration",
                    "title": "Expand DiffDrive tests to custom frame and odometry behaviors",
                    "summary": (
                        "Drive a diff-drive scene with custom frame ids and verify"
                        " published odometry / transforms across unusual parameter"
                        " combinations, not just default command flow."
                    ),
                }
            )

        if not suggestions and blind_spots:
            suggestions.append(
                {
                    "kind": "integration",
                    "title": "Add scene-specific TestFixture regression",
                    "summary": (
                        "Use the scene as a direct TestFixture input, step the server,"
                        " and attach transport or ECS assertions around the uncovered"
                        " interaction edges."
                    ),
                }
            )

        if blind_spots and "action::step_simulation" not in covered_edges:
            suggestions.append(
                {
                    "kind": "harness",
                    "title": "Ensure at least one stepped runtime test exists",
                    "summary": (
                        "The current relevant tests do not appear to step the server;"
                        " add a runtime loop with explicit pre / post conditions so the"
                        " interaction edges are exercised dynamically."
                    ),
                }
            )

        behavior_focus = [
            token
            for token in sorted(behavior_blind_spot_set)
            if token
            and token
            not in {
                "world",
                "model",
                "link",
                "joint",
                "sensor",
                "system",
                "plugin",
            }
        ]
        if behavior_focus:
            suggestions.append(
                {
                    "kind": "assertion",
                    "title": "Add assertion coverage for scene-specific behavior tokens",
                    "summary": (
                        "The relevant tests load related scenes but do not appear to assert"
                        " behavior around these scene-specific tokens: "
                        + ", ".join(behavior_focus[:8])
                        + ". Add topic, service, ECS, or state assertions around them."
                    ),
                }
            )

        return suggestions

    def export_index(self, output_path: Path) -> None:
        payload = {
            "source_root": str(self.source_root),
            "tests": [reference.to_summary() for reference in self._test_references],
        }
        output_path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
