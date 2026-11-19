from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .official_tests import OfficialTestAnalyzer
from .topology import TopologyAnalyzer


LOGGER = logging.getLogger("smigfuzz.component_rag")
TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
SYSTEM_NAME_RE = re.compile(r"gz::sim::systems::[A-Za-z0-9_]+")
TOPIC_RE = re.compile(r"/[A-Za-z0-9_./-]+")

TEST_ANCHOR_PATTERNS = (
    "ServerConfig",
    "SetSdfFile",
    "TestFixture",
    "InternalFixture",
    "transport::Node",
    "Advertise<",
    "Subscribe(",
    "Request(",
    "EntityByComponents",
    "Each<",
    "Run(",
    "OnPreUpdate",
    "OnPostUpdate",
)
SCENE_ANCHOR_PATTERNS = (
    "<plugin",
    "<sensor",
    "<joint",
    "<physics",
    "<topic>",
    "<service>",
    "<model",
    "<world",
    "<performer",
    "<audio",
    "<source",
    "<microphone",
)
CODE_SUFFIXES = {".cc", ".cpp", ".c", ".hh", ".hpp", ".py"}
SCENE_SUFFIXES = {".sdf", ".world"}


def _sorted_unique(values: list[str]) -> list[str]:
    return sorted({value for value in values if value})


def _tokenize(values: list[str]) -> set[str]:
    tokens: set[str] = set()
    for value in values:
        tokens.update(token.lower() for token in TOKEN_RE.findall(value))
    return tokens


def _truncate_list(values: list[str], limit: int) -> list[str]:
    return values[:limit]


@dataclass(slots=True)
class RelationDocument:
    doc_id: str
    source_kind: str
    title: str
    path: str
    interaction_edges: set[str]
    keywords: set[str]
    summary_lines: list[str]

    def to_hit(
        self,
        score: int,
        matched_edges: list[str],
        matched_keywords: list[str],
    ) -> dict[str, Any]:
        return {
            "doc_id": self.doc_id,
            "source_kind": self.source_kind,
            "title": self.title,
            "path": self.path,
            "score": score,
            "matched_edges": matched_edges,
            "matched_keywords": matched_keywords,
            "summary_lines": self.summary_lines,
        }

    def prompt_block(self) -> str:
        lines = [
            f"[{self.source_kind}] {self.title}",
            f"path: {self.path}",
        ]
        lines.extend(self.summary_lines)
        return "\n".join(lines)


@dataclass(slots=True)
class SnippetDocument:
    doc_id: str
    source_kind: str
    title: str
    path: str
    start_line: int
    end_line: int
    anchor: str
    content: str
    interaction_edges: set[str]
    keywords: set[str]

    def to_hit(
        self,
        score: int,
        matched_edges: list[str],
        matched_keywords: list[str],
    ) -> dict[str, Any]:
        return {
            "doc_id": self.doc_id,
            "source_kind": self.source_kind,
            "title": self.title,
            "path": self.path,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "anchor": self.anchor,
            "score": score,
            "matched_edges": matched_edges,
            "matched_keywords": matched_keywords,
            "content": self.content,
        }

    def prompt_block(self) -> str:
        language = "xml" if Path(self.path).suffix in SCENE_SUFFIXES else "cpp"
        return (
            f"[{self.source_kind}] {self.title}:{self.start_line}-{self.end_line}\n"
            f"path: {self.path}\n"
            f"anchor: {self.anchor}\n"
            f"```{language}\n{self.content}\n```"
        )


class ComponentRelationRAG:
    """Retrieve graph and optional snippet evidence for scene-aware prompts."""

    def __init__(
        self,
        source_root: Path,
        seeds_dir: Path,
        official_tests: OfficialTestAnalyzer,
        topology: TopologyAnalyzer | None = None,
        mode: str = "graph",
        max_snippets: int = 3,
        snippet_window: int = 5,
    ) -> None:
        self.source_root = source_root
        self.seeds_dir = seeds_dir
        self.official_tests = official_tests
        self.topology = topology or TopologyAnalyzer()
        self.mode = mode
        self.max_snippets = max(1, max_snippets)
        self.snippet_window = max(2, snippet_window)
        self._documents = self._build_documents()
        self._snippets = self._build_snippets() if self.mode == "hybrid" else []
        LOGGER.info(
            "Indexed %s component-relation documents and %s snippet documents (mode=%s)",
            len(self._documents),
            len(self._snippets),
            self.mode,
        )

    def retrieve(
        self,
        scene_name: str,
        scene_manifest: dict[str, Any],
        coverage_report: dict[str, Any],
        top_k: int = 5,
        max_context_chars: int = 2400,
    ) -> dict[str, Any]:
        query_edges = {
            str(item)
            for item in scene_manifest.get("interaction_edges", [])
            if isinstance(item, str) and item
        }
        query_keywords = {
            str(item)
            for item in scene_manifest.get("keywords", [])
            if isinstance(item, str) and item
        }
        query_keywords.add(Path(scene_name).stem.lower())

        relevant_test_paths = {
            str(item.get("path"))
            for item in coverage_report.get("relevant_tests", [])[:8]
            if isinstance(item, dict) and item.get("path")
        }
        for item in coverage_report.get("relevant_tests", [])[:8]:
            if isinstance(item, dict) and item.get("path"):
                query_keywords.update(_tokenize([Path(str(item["path"])).stem]))

        graph_hits = self._rank_relation_documents(
            scene_name=scene_name,
            query_edges=query_edges,
            query_keywords=query_keywords,
            relevant_test_paths=relevant_test_paths,
            top_k=top_k,
        )

        snippet_hits: list[dict[str, Any]] = []
        if self.mode == "hybrid":
            snippet_hits = self._rank_snippets(
                scene_name=scene_name,
                query_edges=query_edges,
                query_keywords=query_keywords,
                relevant_test_paths=relevant_test_paths,
            )

        focus_terms = _sorted_unique(
            [
                *[edge for hit in graph_hits for edge in hit.get("matched_edges", [])],
                *[keyword for hit in graph_hits for keyword in hit.get("matched_keywords", [])],
                *[edge for hit in snippet_hits for edge in hit.get("matched_edges", [])],
                *[keyword for hit in snippet_hits for keyword in hit.get("matched_keywords", [])],
            ]
        )

        prompt_context = self._build_prompt_context(
            graph_hits=graph_hits,
            snippet_hits=snippet_hits,
            max_context_chars=max_context_chars,
        )

        return {
            "enabled": True,
            "mode": self.mode,
            "query_edges": sorted(query_edges)[:40],
            "query_keywords": sorted(query_keywords)[:40],
            "focus_terms": focus_terms[:32],
            "hits": graph_hits,
            "graph_hits": graph_hits,
            "snippet_hits": snippet_hits,
            "prompt_context": prompt_context,
        }

    def _rank_relation_documents(
        self,
        scene_name: str,
        query_edges: set[str],
        query_keywords: set[str],
        relevant_test_paths: set[str],
        top_k: int,
    ) -> list[dict[str, Any]]:
        ranked: list[tuple[int, RelationDocument, list[str], list[str]]] = []
        for document in self._documents:
            if document.source_kind == "seed" and Path(document.path).name == scene_name:
                continue

            matched_edges = sorted(query_edges & document.interaction_edges)
            matched_keywords = sorted(query_keywords & document.keywords)
            if not matched_edges and not matched_keywords:
                continue

            score = len(matched_edges) * 5 + len(matched_keywords) * 2
            if document.path in relevant_test_paths:
                score += 12
            if scene_name in document.summary_lines:
                score += 4

            if score <= 0:
                continue
            ranked.append((score, document, matched_edges[:10], matched_keywords[:12]))

        ranked.sort(key=lambda item: (-item[0], item[1].source_kind, item[1].title))
        return [
            document.to_hit(score, matched_edges, matched_keywords)
            for score, document, matched_edges, matched_keywords in ranked[:top_k]
        ]

    def _rank_snippets(
        self,
        scene_name: str,
        query_edges: set[str],
        query_keywords: set[str],
        relevant_test_paths: set[str],
    ) -> list[dict[str, Any]]:
        ranked: list[tuple[int, SnippetDocument, list[str], list[str]]] = []
        for snippet in self._snippets:
            if snippet.source_kind == "seed_snippet" and Path(snippet.path).name == scene_name:
                continue

            matched_edges = sorted(query_edges & snippet.interaction_edges)
            matched_keywords = sorted(query_keywords & snippet.keywords)
            if not matched_edges and not matched_keywords:
                continue

            score = len(matched_edges) * 6 + len(matched_keywords) * 3
            if snippet.path in relevant_test_paths:
                score += 10
            if Path(snippet.path).stem.lower() in query_keywords:
                score += 4
            if score <= 0:
                continue
            ranked.append((score, snippet, matched_edges[:8], matched_keywords[:10]))

        ranked.sort(
            key=lambda item: (
                -item[0],
                item[1].source_kind,
                item[1].title,
                item[1].start_line,
            )
        )
        return [
            snippet.to_hit(score, matched_edges, matched_keywords)
            for score, snippet, matched_edges, matched_keywords in ranked[: self.max_snippets]
        ]

    def _build_prompt_context(
        self,
        graph_hits: list[dict[str, Any]],
        snippet_hits: list[dict[str, Any]],
        max_context_chars: int,
    ) -> str:
        blocks: list[str] = []
        current_size = 0

        graph_budget = max_context_chars if not snippet_hits else max(700, max_context_chars // 2)
        snippet_budget = max_context_chars - graph_budget

        for hit in graph_hits:
            block_lines = [
                f"[{hit.get('source_kind')}] {hit.get('title')}",
                f"path: {hit.get('path')}",
            ]
            block_lines.extend(hit.get("summary_lines", [])[:5])
            block = "\n".join(str(item) for item in block_lines if item)
            if current_size and current_size + len(block) + 2 > graph_budget:
                break
            blocks.append(block)
            current_size += len(block) + 2

        snippet_size = 0
        for hit in snippet_hits:
            language = "xml" if Path(str(hit.get("path", ""))).suffix in SCENE_SUFFIXES else "cpp"
            block = (
                f"[{hit.get('source_kind')}] {hit.get('title')}:{hit.get('start_line')}-{hit.get('end_line')}\n"
                f"path: {hit.get('path')}\n"
                f"anchor: {hit.get('anchor')}\n"
                f"```{language}\n{hit.get('content', '')}\n```"
            )
            if snippet_size and snippet_size + len(block) + 2 > snippet_budget:
                break
            blocks.append(block)
            snippet_size += len(block) + 2

        return "\n\n".join(blocks)

    def _build_documents(self) -> list[RelationDocument]:
        documents: list[RelationDocument] = []
        documents.extend(self._build_test_documents())
        documents.extend(self._build_seed_documents())
        return documents

    def _build_test_documents(self) -> list[RelationDocument]:
        documents: list[RelationDocument] = []
        for reference in self.official_tests.references:
            title = reference.path.name
            keywords = set(reference.keywords)
            keywords.update(_tokenize([reference.path.stem]))
            keywords.update(scene.lower() for scene in reference.referenced_scenes)
            summary_lines = [
                f"kind: {reference.kind}",
                f"referenced_scenes: {', '.join(reference.referenced_scenes[:6]) or 'none'}",
                (
                    "covered_interactions: "
                    + ", ".join(sorted(reference.covered_interactions)[:14])
                ),
                "keywords: " + ", ".join(sorted(keywords)[:14]),
            ]
            documents.append(
                RelationDocument(
                    doc_id=f"test::{reference.path}",
                    source_kind="official_test",
                    title=title,
                    path=str(reference.path),
                    interaction_edges=set(reference.covered_interactions),
                    keywords=keywords,
                    summary_lines=summary_lines,
                )
            )
        return documents

    def _build_seed_documents(self) -> list[RelationDocument]:
        documents: list[RelationDocument] = []
        if not self.seeds_dir.exists():
            return documents

        for seed_path in sorted(self.seeds_dir.glob("*.sdf")):
            try:
                content = seed_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            manifest = self.topology.analyze(content)
            interaction_edges = {
                str(item)
                for item in manifest.get("interaction_edges", [])
                if isinstance(item, str) and item
            }
            keywords = {
                str(item)
                for item in manifest.get("keywords", [])
                if isinstance(item, str) and item
            }
            keywords.update(_tokenize([seed_path.stem]))

            systems = [
                item.get("name", "")
                for item in manifest.get("plugins", [])
                if isinstance(item, dict) and item.get("name")
            ]
            sensors = [
                item.get("type", "")
                for item in manifest.get("sensors", [])
                if isinstance(item, dict) and item.get("type")
            ]
            joints = [
                item.get("type", "")
                for item in manifest.get("joints", [])
                if isinstance(item, dict) and item.get("type")
            ]

            summary_lines = [
                f"signature: {manifest.get('signature', '')}",
                f"systems: {', '.join(_sorted_unique(systems)[:8]) or 'none'}",
                f"sensors: {', '.join(_sorted_unique(sensors)[:8]) or 'none'}",
                f"joints: {', '.join(_sorted_unique(joints)[:8]) or 'none'}",
                "interaction_edges: " + ", ".join(sorted(interaction_edges)[:14]),
            ]
            documents.append(
                RelationDocument(
                    doc_id=f"seed::{seed_path.name}",
                    source_kind="seed",
                    title=seed_path.name,
                    path=str(seed_path),
                    interaction_edges=interaction_edges,
                    keywords=keywords,
                    summary_lines=summary_lines,
                )
            )
        return documents

    def _build_snippets(self) -> list[SnippetDocument]:
        snippets: list[SnippetDocument] = []
        snippets.extend(self._build_test_snippets())
        snippets.extend(self._build_seed_snippets())
        return snippets

    def _build_test_snippets(self) -> list[SnippetDocument]:
        snippets: list[SnippetDocument] = []
        for reference in self.official_tests.references:
            try:
                content = reference.path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            snippets.extend(
                self._snippetize_text(
                    path=reference.path,
                    title=reference.path.name,
                    source_kind="official_test_snippet",
                    content=content,
                    base_edges=set(reference.covered_interactions),
                    base_keywords=set(reference.keywords) | _tokenize([reference.path.stem]),
                )
            )
        return snippets

    def _build_seed_snippets(self) -> list[SnippetDocument]:
        snippets: list[SnippetDocument] = []
        if not self.seeds_dir.exists():
            return snippets

        for seed_path in sorted(self.seeds_dir.glob("*.sdf")):
            try:
                content = seed_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            manifest = self.topology.analyze(content)
            base_edges = {
                str(item)
                for item in manifest.get("interaction_edges", [])
                if isinstance(item, str) and item
            }
            base_keywords = {
                str(item)
                for item in manifest.get("keywords", [])
                if isinstance(item, str) and item
            }
            base_keywords.update(_tokenize([seed_path.stem]))
            snippets.extend(
                self._snippetize_text(
                    path=seed_path,
                    title=seed_path.name,
                    source_kind="seed_snippet",
                    content=content,
                    base_edges=base_edges,
                    base_keywords=base_keywords,
                )
            )
        return snippets

    def _snippetize_text(
        self,
        path: Path,
        title: str,
        source_kind: str,
        content: str,
        base_edges: set[str],
        base_keywords: set[str],
    ) -> list[SnippetDocument]:
        lines = content.splitlines()
        anchors = self._find_anchor_lines(path, lines)
        spans = self._merge_anchor_spans(anchors, len(lines))

        snippets: list[SnippetDocument] = []
        for span_index, (start, end, anchor) in enumerate(spans[: self.max_snippets + 4]):
            snippet_text = "\n".join(lines[start:end]).strip()
            if not snippet_text:
                continue

            snippet_edges = set(base_edges)
            if path.suffix in CODE_SUFFIXES:
                snippet_edges.update(OfficialTestAnalyzer._extract_api_interactions(snippet_text))
            snippet_keywords = set(base_keywords)
            snippet_keywords.update(_tokenize([snippet_text]))
            snippet_keywords.update(token.lower() for token in SYSTEM_NAME_RE.findall(snippet_text))
            snippet_keywords.update(token.lower() for token in TOPIC_RE.findall(snippet_text))

            snippets.append(
                SnippetDocument(
                    doc_id=f"snippet::{path}::{span_index}",
                    source_kind=source_kind,
                    title=title,
                    path=str(path),
                    start_line=start + 1,
                    end_line=end,
                    anchor=anchor,
                    content=snippet_text[:900],
                    interaction_edges=snippet_edges,
                    keywords=snippet_keywords,
                )
            )
        return snippets

    def _find_anchor_lines(self, path: Path, lines: list[str]) -> list[tuple[int, str]]:
        anchors: list[tuple[int, str]] = []
        patterns = TEST_ANCHOR_PATTERNS if path.suffix in CODE_SUFFIXES else SCENE_ANCHOR_PATTERNS
        for index, line in enumerate(lines):
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("#include"):
                continue
            if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
                continue
            if "http://" in stripped or "https://" in stripped:
                continue

            for pattern in patterns:
                if pattern in stripped:
                    anchors.append((index, pattern))
                    break
            else:
                system_match = SYSTEM_NAME_RE.search(stripped)
                if system_match:
                    anchors.append((index, system_match.group(0)))
                    continue
                topic_match = TOPIC_RE.search(stripped)
                if topic_match and len(topic_match.group(0)) > 8:
                    anchors.append((index, topic_match.group(0)))

        if not anchors and lines:
            anchors.append((0, "file_head"))
        return anchors

    def _merge_anchor_spans(
        self,
        anchors: list[tuple[int, str]],
        line_count: int,
    ) -> list[tuple[int, int, str]]:
        spans: list[tuple[int, int, str]] = []
        for index, anchor in anchors:
            start = max(0, index - self.snippet_window)
            end = min(line_count, index + self.snippet_window + 1)
            if spans and start <= spans[-1][1]:
                prev_start, prev_end, prev_anchor = spans[-1]
                spans[-1] = (prev_start, max(prev_end, end), f"{prev_anchor}|{anchor}")
                continue
            spans.append((start, end, anchor))
        return spans[: max(6, self.max_snippets + 2)]
