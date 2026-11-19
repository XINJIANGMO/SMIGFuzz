from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


DEFAULT_WORKSPACE_ROOT = Path(
    os.getenv("SMIGFUZZ_WORKSPACE_ROOT") or os.getenv("GRASP_WORKSPACE_ROOT") or str(Path.home() / "gz_jetty")
)
DEFAULT_BUILD_DIR = Path(
    os.getenv("SMIGFUZZ_BUILD_DIR") or os.getenv("GRASP_BUILD_DIR") or str(DEFAULT_WORKSPACE_ROOT / "build")
)
DEFAULT_SOURCE_ROOT = Path(
    os.getenv("SMIGFUZZ_SOURCE_ROOT") or os.getenv("GRASP_SOURCE_ROOT") or str(DEFAULT_WORKSPACE_ROOT / "src")
)


def _default_api_key_file() -> Path:
    return Path(__file__).resolve().parents[2] / "api_key"


def _read_api_key(path: Path) -> str | None:
    if not path.exists():
        return None
    value = path.read_text(encoding="utf-8").strip()
    return value or None


def resolve_api_key(api_key_file: Path | None = None) -> str | None:
    for env_name in ("SMIGFUZZ_API_KEY", "DEEPSEEK_API_KEY", "OPENAI_API_KEY"):
        value = os.getenv(env_name)
        if value:
            return value

    target = api_key_file or _default_api_key_file()
    return _read_api_key(target)


@dataclass(slots=True)
class PathConfig:
    base_dir: Path = field(
        default_factory=lambda: Path(__file__).resolve().parents[2]
    )
    seeds_dir: Path = field(init=False)
    formulas_file: Path = field(init=False)
    artifacts_dir: Path = field(init=False)
    generated_dir: Path = field(init=False)
    corpus_dir: Path = field(init=False)
    crashes_dir: Path = field(init=False)
    raw_crashes_dir: Path = field(init=False)
    unique_crashes_dir: Path = field(init=False)
    existing_crashes_dir: Path = field(init=False)
    existing_assert_crashes_dir: Path = field(init=False)
    existing_guarded_crashes_dir: Path = field(init=False)
    manifests_dir: Path = field(init=False)
    reports_dir: Path = field(init=False)
    coverage_dir: Path = field(init=False)
    logs_dir: Path = field(init=False)
    coverage_log_file: Path = field(init=False)
    api_key_file: Path = field(init=False)
    dart_repo_dir: Path = field(init=False)

    def __post_init__(self) -> None:
        self.base_dir = self.base_dir.resolve()
        self.seeds_dir = self.base_dir / "data" / "seeds"
        self.formulas_file = self.base_dir / "data" / "formulas.json"
        self.artifacts_dir = self.base_dir / "artifacts"
        self.generated_dir = self.artifacts_dir / "generated"
        self.corpus_dir = self.artifacts_dir / "corpus"
        self.crashes_dir = self.artifacts_dir / "crashes"
        self.raw_crashes_dir = self.crashes_dir / "raw"
        self.unique_crashes_dir = self.crashes_dir / "unique"
        self.existing_crashes_dir = self.crashes_dir / "existing"
        self.existing_assert_crashes_dir = self.existing_crashes_dir / "assert"
        self.existing_guarded_crashes_dir = self.existing_crashes_dir / "guarded"
        self.manifests_dir = self.artifacts_dir / "manifests"
        self.reports_dir = self.artifacts_dir / "reports"
        self.coverage_dir = self.artifacts_dir / "coverage"
        self.logs_dir = self.artifacts_dir / "logs"
        self.coverage_log_file = self.coverage_dir / "cov_line.csv"
        self.api_key_file = self.base_dir / "api_key"
        self.dart_repo_dir = self.base_dir / "dart"

    def ensure(self) -> None:
        for directory in (
            self.artifacts_dir,
            self.generated_dir,
            self.corpus_dir,
            self.crashes_dir,
            self.raw_crashes_dir,
            self.unique_crashes_dir,
            self.existing_crashes_dir,
            self.existing_assert_crashes_dir,
            self.existing_guarded_crashes_dir,
            self.manifests_dir,
            self.reports_dir,
            self.coverage_dir,
            self.logs_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)


@dataclass(slots=True)
class RunConfig:
    lifecycle_max_candidates: int = 3
    lifecycle_observation_steps: int = 20
    duration: int | None = None
    once: bool = False
    seed_path: Path | None = None
    use_llm: bool = True
    refresh_formulas: bool = False
    prepare_only: bool = False
    inner_loop_count: int = 20
    sim_iterations_fast: int = 120
    timeout_sec: int = 120
    max_sdf_size_bytes: int = 512 * 1024
    min_cov_increase: int = 100
    stagnation_threshold: int = 5
    workspace_root: Path = field(default_factory=lambda: DEFAULT_WORKSPACE_ROOT)
    source_root: Path = field(default_factory=lambda: DEFAULT_SOURCE_ROOT)
    build_dir: Path = field(default_factory=lambda: DEFAULT_BUILD_DIR)
    gz_binary: str = "gz"
    erb_binary: str = "erb"
    lcov_binary: str = "lcov"
    enable_component_rag: bool = False
    component_rag_mode: str = "graph"
    rag_top_k: int = 5
    rag_max_context_chars: int = 2400
    rag_max_snippets: int = 3
    rag_snippet_window: int = 5
    avoid_crash_similar_sources: bool = True
    crash_similarity_threshold: float = 0.72
    source_selection_retries: int = 8
    model: str = field(
        default_factory=lambda: os.getenv("SMIGFUZZ_MODEL")
        or os.getenv("DEEPSEEK_MODEL")
        or os.getenv("OPENAI_MODEL")
        or "gpt-4o"
    )
    base_url: str | None = field(
        default_factory=lambda: os.getenv("SMIGFUZZ_BASE_URL")
        or os.getenv("DEEPSEEK_BASE_URL")
        or os.getenv("OPENAI_BASE_URL")
        or "https://api.openai.com/v1"
    )
    api_key_file: Path = field(default_factory=_default_api_key_file)
    api_key: str | None = field(default_factory=resolve_api_key)

    @property
    def llm_enabled(self) -> bool:
        return self.use_llm and bool(self.api_key)
