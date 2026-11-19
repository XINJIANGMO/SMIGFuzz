from __future__ import annotations

import json
import hashlib
import time
import logging
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from .topology import TopologyAnalyzer

try:
    from openai import OpenAI
except ImportError:  # pragma: no cover - optional runtime dependency
    OpenAI = None


LOGGER = logging.getLogger("smigfuzz.knowledge")
SCALAR_RE = re.compile(r"^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$")

TAG_CONSTRAINTS = {
    "mass": "mass > 0",
    "radius": "radius > 0",
    "length": "length > 0",
    "range": "range > 0",
    "stiffness": "stiffness >= 0",
    "damping": "damping >= 0",
    "friction": "friction must be finite",
    "max_step_size": "max_step_size > 0",
    "real_time_factor": "real_time_factor >= 0",
    "ixx": "inertia matrix should remain positive semi-definite",
    "iyy": "inertia matrix should remain positive semi-definite",
    "izz": "inertia matrix should remain positive semi-definite",
    "ixy": "inertia matrix should remain positive semi-definite",
    "ixz": "inertia matrix should remain positive semi-definite",
    "iyz": "inertia matrix should remain positive semi-definite",
    "lower": "joint lower limit <= upper limit",
    "upper": "joint lower limit <= upper limit",
    "temperature": "temperature should remain finite",
    "temperature_gradient": "temperature_gradient should remain finite",
    "constant": "light attenuation coefficients >= 0",
    "linear": "light attenuation coefficients >= 0",
    "quadratic": "light attenuation coefficients >= 0",
    "width": "image width > 0",
    "height": "image height > 0",
}

TAG_EQUATIONS = {
    "mass": "F = ma",
    "stiffness": "F = -kx - cv",
    "damping": "F = -kx - cv",
    "friction": "F_friction = mu * N",
    "ixx": "tau = I * alpha",
    "iyy": "tau = I * alpha",
    "izz": "tau = I * alpha",
    "radius": "I = m * r^2",
    "length": "I = m * r^2",
    "temperature_gradient": "temperature(h) = temperature0 + gradient * h",
    "constant": "attenuation = c + l * d + q * d^2",
    "linear": "attenuation = c + l * d + q * d^2",
    "quadratic": "attenuation = c + l * d + q * d^2",
}


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        normalized = value.strip()
        if not normalized or normalized in seen:
            continue
        seen.add(normalized)
        result.append(normalized)
    return result


def _listify(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item) for item in value]
    if isinstance(value, str):
        return [value]
    return []


def _extract_json_object(text: str) -> dict[str, Any]:
    content = text.strip()
    if content.startswith("```"):
        content = re.sub(r"^```[a-zA-Z0-9_-]*\n?", "", content)
        content = re.sub(r"\n?```$", "", content)
        content = content.strip()

    try:
        parsed = json.loads(content)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    start = content.find("{")
    end = content.rfind("}")
    if start != -1 and end != -1 and end > start:
        parsed = json.loads(content[start : end + 1])
        if isinstance(parsed, dict):
            return parsed

    raise json.JSONDecodeError("No JSON object found", content, 0)


class FormulaStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.data = self._load()

    def _load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {}
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            LOGGER.warning("Failed to decode %s, starting with an empty formula store.", self.path)
            return {}

    def save(self) -> None:
        self.path.write_text(
            json.dumps(self.data, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    def get(self, key: str) -> dict[str, Any] | None:
        value = self.data.get(key)
        if isinstance(value, dict):
            return value
        return None

    def upsert(self, key: str, context: dict[str, Any]) -> None:
        self.data[key] = context
        self.save()


class HeuristicFormulaExtractor:
    def __init__(self, topology: TopologyAnalyzer | None = None) -> None:
        self.topology = topology or TopologyAnalyzer()

    def extract(self, seed_content: str) -> dict[str, Any]:
        manifest = self.topology.analyze(seed_content)

        mechanisms = []
        for plugin in manifest["plugins"]:
            if plugin["name"]:
                mechanisms.append(plugin["name"])
            elif plugin["filename"]:
                mechanisms.append(plugin["filename"])
        for sensor in manifest["sensors"]:
            if sensor["type"]:
                mechanisms.append(f"{sensor['type']} sensor")
        for joint in manifest["joints"]:
            if joint["type"]:
                mechanisms.append(f"{joint['type']} joint")
        if manifest["mimic_edges"]:
            mechanisms.append("mimic coupling")

        variables: list[str] = []
        constraints: list[str] = []
        equations: list[str] = []

        try:
            root = ET.fromstring(seed_content)
        except ET.ParseError:
            return {
                "mechanisms": _dedupe(mechanisms),
                "variables": [],
                "constraints": [],
                "equations": [],
                "source": "heuristic",
            }

        for element in root.iter():
            text = (element.text or "").strip()
            if not text:
                continue
            if not SCALAR_RE.match(text) and not self._is_numeric_vector(text):
                continue

            tag = element.tag
            variables.append(tag)
            if tag in TAG_CONSTRAINTS:
                constraints.append(TAG_CONSTRAINTS[tag])
            if tag in TAG_EQUATIONS:
                equations.append(TAG_EQUATIONS[tag])

        return {
            "mechanisms": _dedupe(mechanisms),
            "variables": _dedupe(variables),
            "constraints": _dedupe(constraints),
            "equations": _dedupe(equations),
            "source": "heuristic",
        }

    @staticmethod
    def _is_numeric_vector(text: str) -> bool:
        parts = text.split()
        if len(parts) < 2:
            return False
        return all(SCALAR_RE.match(part) for part in parts)


class LLMFormulaExtractor:
    def __init__(self, api_key: str | None, model: str, base_url: str | None = None) -> None:
        self.api_key = api_key
        self.model = model
        self.base_url = base_url
        self.client = None
        self.deadline = None

        if not api_key or OpenAI is None:
            return

        try:
            self.client = OpenAI(api_key=api_key, base_url=base_url, max_retries=0)
        except Exception as exc:  # pragma: no cover - network/service dependent
            LOGGER.warning("Failed to initialize OpenAI client: %s", exc)

    @property
    def available(self) -> bool:
        return self.client is not None

    def extract(
        self,
        seed_content: str,
        retrieval_context: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        if not self.client or (self.deadline is not None and time.monotonic() >= self.deadline):
            return None

        prompt = (
            "You are a robotics simulation analyst.\n"
            "Extract a concise JSON object with keys: mechanisms, variables, constraints, equations.\n"
            "Each value must be a short string array.\n"
            "If component-relation retrieval evidence is provided, use it as supporting context rather than"
            " overriding the actual SDF snippet.\n"
            "Return JSON only."
        )

        try:
            payload: dict[str, Any] = {
                "seed_excerpt": seed_content[:5000],
            }
            if retrieval_context:
                payload["component_relation_rag"] = {
                    "mode": retrieval_context.get("mode", "graph"),
                    "focus_terms": retrieval_context.get("focus_terms", [])[:24],
                    "graph_hits": [
                        {
                            "source_kind": item.get("source_kind"),
                            "title": item.get("title"),
                            "path": item.get("path"),
                            "matched_edges": item.get("matched_edges", [])[:8],
                            "matched_keywords": item.get("matched_keywords", [])[:8],
                            "summary_lines": item.get("summary_lines", [])[:5],
                        }
                        for item in retrieval_context.get("graph_hits", retrieval_context.get("hits", []))[:4]
                        if isinstance(item, dict)
                    ],
                    "snippet_hits": [
                        {
                            "source_kind": item.get("source_kind"),
                            "title": item.get("title"),
                            "path": item.get("path"),
                            "start_line": item.get("start_line"),
                            "end_line": item.get("end_line"),
                            "anchor": item.get("anchor"),
                            "matched_edges": item.get("matched_edges", [])[:6],
                            "matched_keywords": item.get("matched_keywords", [])[:6],
                        }
                        for item in retrieval_context.get("snippet_hits", [])[:3]
                        if isinstance(item, dict)
                    ],
                    "prompt_context": str(retrieval_context.get("prompt_context", ""))[:1800],
                }
            response = self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": prompt},
                    {
                        "role": "user",
                        "content": json.dumps(payload, ensure_ascii=False),
                    },
                ],
                temperature=0.1,
                timeout=max(0.001, min(30, self.deadline - time.monotonic())) if self.deadline else 30,
            )
            content = response.choices[0].message.content or ""
            data = _extract_json_object(content)
            return {
                "mechanisms": _dedupe(_listify(data.get("mechanisms"))),
                "variables": _dedupe(_listify(data.get("variables"))),
                "constraints": _dedupe(_listify(data.get("constraints"))),
                "equations": _dedupe(_listify(data.get("equations"))),
                "source": "llm+rag" if retrieval_context else "llm",
            }
        except Exception as exc:  # pragma: no cover - network/service dependent
            LOGGER.warning("LLM formula extraction failed: %s", exc)
            return None




class FormulaService:
    def __init__(
        self,
        store: FormulaStore,
        heuristic: HeuristicFormulaExtractor,
        llm: LLMFormulaExtractor | None = None,
    ) -> None:
        self.store = store
        self.heuristic = heuristic
        self.llm = llm

    def get_or_extract(
        self,
        seed_name: str,
        seed_content: str,
        refresh: bool = False,
        cache_namespace: str = "default",
        retrieval_context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        cache_key = f"{seed_name}::{hashlib.sha256(seed_content.encode()).hexdigest()[:16]}::{cache_namespace}"
        if not refresh:
            cached = self.store.get(cache_key)
            if cached:
                return cached

        heuristic_data = self.heuristic.extract(seed_content)
        llm_data = (
            self.llm.extract(seed_content, retrieval_context=retrieval_context)
            if self.llm and self.llm.available
            else None
        )
        merged = self._merge_contexts(heuristic_data, llm_data)
        self.store.upsert(cache_key, merged)
        return merged

    @staticmethod
    def _merge_contexts(
        heuristic_data: dict[str, Any],
        llm_data: dict[str, Any] | None,
    ) -> dict[str, Any]:
        if not llm_data:
            return heuristic_data

        llm_source = str(llm_data.get("source", "llm"))
        return {
            "mechanisms": _dedupe(
                _listify(heuristic_data.get("mechanisms"))
                + _listify(llm_data.get("mechanisms"))
            ),
            "variables": _dedupe(
                _listify(heuristic_data.get("variables"))
                + _listify(llm_data.get("variables"))
            ),
            "constraints": _dedupe(
                _listify(heuristic_data.get("constraints"))
                + _listify(llm_data.get("constraints"))
            ),
            "equations": _dedupe(
                _listify(heuristic_data.get("equations"))
                + _listify(llm_data.get("equations"))
            ),
            "source": "heuristic+llm+rag" if "rag" in llm_source else "heuristic+llm",
        }
