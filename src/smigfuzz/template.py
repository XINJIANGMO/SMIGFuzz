from __future__ import annotations

import random
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any


SCALAR_RE = re.compile(r"^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$")
VECTOR_RE = re.compile(
    r"^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?"
    r"(?:\s+[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)+$"
)
TARGET_TAGS = {
    "mass",
    "friction",
    "damping",
    "stiffness",
    "radius",
    "length",
    "range",
    "constant",
    "linear",
    "quadratic",
    "ixx",
    "iyy",
    "izz",
    "ixy",
    "ixz",
    "iyz",
    "lower",
    "upper",
    "width",
    "height",
    "xyz",
    "size",
    "max_step_size",
    "real_time_factor",
}

HELPER_SNIPPETS = {
    "bad_positive": (
        "def bad_positive\n"
        "  choose([0.0, -1.0, -1.0e-12, 1.0e-320, 1.0e9, Float::NAN, Float::INFINITY])\n"
        "end\n"
    ),
    "bad_scalar": (
        "def bad_scalar\n"
        "  choose([Float::NAN, Float::INFINITY, -9999.0, -1.0, 0.0, 1.0e-320, 1.0e9])\n"
        "end\n"
    ),
    "bad_inertia": (
        "def bad_inertia\n"
        "  choose([-1.0, 0.0, 1.0e-320, Float::NAN, Float::INFINITY])\n"
        "end\n"
    ),
    "bad_axis": (
        "def bad_axis\n"
        "  choose([\"0 0 0\", \"nan 0 1\", \"1e309 0 0\", \"-1 0 0\"])\n"
        "end\n"
    ),
    "bad_size2": (
        "def bad_size2\n"
        "  choose([\"0 0\", \"-1 1\", \"1e-320 1e-320\", \"1e9 1e9\"])\n"
        "end\n"
    ),
    "bad_size3": (
        "def bad_size3\n"
        "  choose([\"0 0 0\", \"-1 1 1\", \"1e-320 1e-320 1e-320\", \"1e9 1e9 1e9\"])\n"
        "end\n"
    ),
    "bad_limit_pair": (
        "@limit_pairs = {}\n"
        "def bad_limit_lower(key)\n"
        "  (@limit_pairs[key] ||= [choose([0.1, 1.57, 3.14]), choose([-0.1, -1.57, -3.14])])[0]\n"
        "end\n"
        "def bad_limit_upper(key)\n"
        "  (@limit_pairs[key] ||= [choose([0.1, 1.57, 3.14]), choose([-0.1, -1.57, -3.14])])[1]\n"
        "end\n"
    ),
}

HELPER_SNIPPETS["bad_pd_block"] = "@pd_blocks = {}\ndef bad_pd_block(key, index)\n  (@pd_blocks[key] ||= begin\n    a = choose([1.0, 2.0, 4.0])\n    b = choose([1.0, 2.0, 4.0])\n    [a, b, a + b + 1.0]\n  end)[index]\nend\n"

TAG_TO_HELPER = {
    "mass": "bad_positive",
    "radius": "bad_positive",
    "length": "bad_positive",
    "range": "bad_positive",
    "width": "bad_positive",
    "height": "bad_positive",
    "max_step_size": "bad_positive",
    "real_time_factor": "bad_positive",
    "friction": "bad_scalar",
    "damping": "bad_scalar",
    "stiffness": "bad_scalar",
    "constant": "bad_scalar",
    "linear": "bad_scalar",
    "quadratic": "bad_scalar",
    "ixx": "bad_inertia",
    "iyy": "bad_inertia",
    "izz": "bad_inertia",
    "ixy": "bad_inertia",
    "ixz": "bad_inertia",
    "iyz": "bad_inertia",
    "xyz": "bad_axis",
}


@dataclass(slots=True)
class TemplateBuildResult:
    erb: str
    mutation_summary: list[str]
    aggressive: bool
    mutation_plan: list[dict[str, Any]] = field(default_factory=list)


@dataclass(slots=True)
class MutationCandidate:
    key: str
    tag: str
    helper: str
    score: int
    elements: tuple[ET.Element, ...]


class TemplateBuilder:
    """Builds ERB templates that preserve structure and violate semantics."""

    def __init__(self, rng: random.Random | None = None) -> None:
        self.rng = rng or random.Random()

    def build(
        self,
        seed_name: str,
        seed_content: str,
        formula_context: dict[str, Any] | None,
        aggressive: bool = False,
    ) -> TemplateBuildResult:
        del seed_name  # currently unused, kept for future per-seed strategies

        try:
            root = ET.fromstring(seed_content)
        except ET.ParseError:
            return TemplateBuildResult(
                erb=self._render_header({"bad_scalar"}) + seed_content,
                mutation_summary=["fallback:unparsed_seed"],
                aggressive=aggressive,
            )

        context_tokens = self._context_tokens(formula_context or {})
        candidates = self._collect_candidates(root, context_tokens, aggressive)
        if not candidates:
            return TemplateBuildResult(
                erb=self._render_header({"bad_scalar"}) + ET.tostring(root, encoding="unicode"),
                mutation_summary=["fallback:no_numeric_candidates"],
                aggressive=aggressive,
            )

        self.rng.shuffle(candidates)
        candidates.sort(key=lambda item: item.score, reverse=True)

        selected: list[MutationCandidate] = []
        used_keys: set[str] = set()
        used_elements: set[int] = set()
        mutation_budget = 4 if aggressive else 2
        for candidate in candidates:
            if candidate.key in used_keys or any(id(e) in used_elements for e in candidate.elements):
                continue
            selected.append(candidate)
            used_keys.add(candidate.key)
            used_elements.update(id(e) for e in candidate.elements)
            if len(selected) >= mutation_budget:
                break

        used_helpers: set[str] = set()
        placeholders: dict[str, str] = {}
        mutation_summary: list[str] = []

        plan = []
        paths = {}
        def record_paths(element, path):
            paths[id(element)] = path
            for i, child in enumerate(element):
                record_paths(child, f"{path}/{child.tag}[{i}]")
        record_paths(root, root.tag)

        for index, candidate in enumerate(selected):
            plan.append(dict(evidence="built-in operator with validated numeric source slots", operator=candidate.helper, paths=[paths[id(e)] for e in candidate.elements], original_values=[e.text for e in candidate.elements]))
            if candidate.helper == "bad_pd_block":
                for slot, element in enumerate(candidate.elements):
                    placeholder = f"__ERB_PD_{index}_{slot}__"
                    element.text = placeholder
                    placeholders[placeholder] = f"<%= bad_pd_block({index}, {slot}) %>"
                used_helpers.add("bad_pd_block")
                mutation_summary.append("positive-definite block -> xx*yy-xy^2 < 0")
                continue
            if candidate.helper == "bad_limit_pair":
                lower_placeholder = f"__ERB_EXPR_LIMIT_LOWER_{index}__"
                upper_placeholder = f"__ERB_EXPR_LIMIT_UPPER_{index}__"
                candidate.elements[0].text = lower_placeholder
                candidate.elements[1].text = upper_placeholder
                placeholders[lower_placeholder] = f"<%= bad_limit_lower({index}) %>"
                placeholders[upper_placeholder] = f"<%= bad_limit_upper({index}) %>"
                used_helpers.add("bad_limit_pair")
                mutation_summary.append("lower/upper -> paradoxical limit pair")
                continue

            placeholder = f"__ERB_EXPR_{index}__"
            candidate.elements[0].text = placeholder
            placeholders[placeholder] = f"<%= {candidate.helper} %>"
            used_helpers.add(candidate.helper)
            mutation_summary.append(f"{candidate.tag} -> {candidate.helper}")

        if hasattr(ET, "indent"):
            ET.indent(root, space="  ")

        xml_text = ET.tostring(root, encoding="unicode")
        for placeholder, expression in placeholders.items():
            xml_text = xml_text.replace(placeholder, expression)

        erb = self._render_header(used_helpers) + xml_text
        return TemplateBuildResult(
            erb=erb,
            mutation_summary=mutation_summary,
            mutation_plan=plan,
            aggressive=aggressive,
        )

    def _collect_candidates(
        self,
        root: ET.Element,
        context_tokens: set[str],
        aggressive: bool,
    ) -> list[MutationCandidate]:
        candidates: list[MutationCandidate] = []

        for parent in root.iter():
            fields = ("xx", "yy", "xy") if parent.tag == "fluid_added_mass" else (("ixx", "iyy", "ixy") if parent.tag == "inertia" else ())
            if fields:
                elements = tuple(parent.find(name) for name in fields)
                if all(e is not None and SCALAR_RE.fullmatch((e.text or "").strip()) for e in elements):
                    candidates.append(MutationCandidate(key=f"pd:{id(parent)}", tag=parent.tag, helper="bad_pd_block", score=11, elements=elements))
            lower = parent.find("lower")
            upper = parent.find("upper")
            if lower is not None and upper is not None:
                lower_text = (lower.text or "").strip()
                upper_text = (upper.text or "").strip()
                if SCALAR_RE.match(lower_text) and SCALAR_RE.match(upper_text):
                    candidates.append(
                        MutationCandidate(
                            key=f"limit:{id(parent)}",
                            tag="lower_upper_pair",
                            helper="bad_limit_pair",
                            score=10,
                            elements=(lower, upper),
                        )
                    )

        for element in root.iter():
            tag = element.tag
            text = (element.text or "").strip()
            if not text or tag in {"lower", "upper"}:
                continue

            helper = self._helper_for_element(tag, text, aggressive)
            if not helper:
                continue

            score = 1
            if tag in TARGET_TAGS:
                score += 2
            if tag in context_tokens:
                score += 3

            candidates.append(
                MutationCandidate(
                    key=f"{id(element)}",
                    tag=tag,
                    helper=helper,
                    score=score,
                    elements=(element,),
                )
            )

        return candidates

    @staticmethod
    def structure_matches(template: str, rendered: str) -> bool:
        # Expressions replace field values only; Ruby control/header blocks vanish.
        skeleton = re.sub(r"<%=.*?%>", "0", template, flags=re.DOTALL)
        skeleton = re.sub(r"<%.*?%>", "", skeleton, flags=re.DOTALL)
        try:
            before, after = ET.fromstring(skeleton), ET.fromstring(rendered)
        except ET.ParseError:
            return False
        def shape(root):
            return [(e.tag, sorted(e.attrib.items()), len(e)) for e in root.iter()]
        return shape(before) == shape(after)

    @staticmethod
    def _helper_for_element(tag: str, text: str, aggressive: bool) -> str | None:
        if tag in TAG_TO_HELPER and SCALAR_RE.match(text):
            return TAG_TO_HELPER[tag]

        if tag == "size" and VECTOR_RE.match(text):
            parts = text.split()
            if len(parts) == 2:
                return "bad_size2"
            if len(parts) == 3:
                return "bad_size3"

        if aggressive and SCALAR_RE.match(text):
            return "bad_scalar"

        return None

    @staticmethod
    def _context_tokens(formula_context: dict[str, Any]) -> set[str]:
        tokens: set[str] = set()
        for value in formula_context.values():
            if isinstance(value, list):
                for item in value:
                    for token in re.findall(r"[a-zA-Z_]+", str(item).lower()):
                        tokens.add(token)
            elif isinstance(value, str):
                for token in re.findall(r"[a-zA-Z_]+", value.lower()):
                    tokens.add(token)
        return tokens

    @staticmethod
    def _render_header(used_helpers: set[str]) -> str:
        lines = [
            "<%",
            "fuzz_seed = ENV.fetch('SEED', Time.now.to_i.to_s).to_i",
            "srand(fuzz_seed)",
            "def choose(values)",
            "  values[rand(values.length)]",
            "end",
        ]

        for helper in sorted(used_helpers):
            snippet = HELPER_SNIPPETS.get(helper)
            if snippet:
                lines.extend(snippet.rstrip().splitlines())

        lines.append("%>")
        lines.append("")
        return "\n".join(lines)
