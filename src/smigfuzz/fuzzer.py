from __future__ import annotations

import argparse
import json
import logging
import random
import subprocess
import time
from pathlib import Path
from typing import Any

from .component_rag import ComponentRelationRAG
from .config import DEFAULT_BUILD_DIR, DEFAULT_SOURCE_ROOT, DEFAULT_WORKSPACE_ROOT, PathConfig, RunConfig
from .knowledge import (
    FormulaService,
    FormulaStore,
    HeuristicFormulaExtractor,
    LLMFormulaExtractor,
)
from .official_tests import OfficialTestAnalyzer
from .runtime import (
    classify_execution,
    CoverageTracker,
    CrashStore,
    GazeboRunner,
)
from .lifecycle import LifecycleRunner, candidates
from .template import TemplateBuilder
from .topology import TopologyAnalyzer


LOGGER = logging.getLogger("smigfuzz")


def configure_logging(log_file: Path, level: str) -> None:
    log_file.parent.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s - [%(levelname)s] - %(name)s - %(message)s",
        handlers=[
            logging.FileHandler(log_file, encoding="utf-8"),
            logging.StreamHandler(),
        ],
        force=True,
    )


class SMIGFuzzer:
    def __init__(self, paths: PathConfig, config: RunConfig) -> None:
        self.paths = paths
        self.config = config
        self.paths.ensure()

        self.rng = random.Random()
        self.topology = TopologyAnalyzer()
        self.prepared_formulas = {}
        self.template_priorities = {}
        self.official_tests = OfficialTestAnalyzer(config.source_root, self.topology)
        self.component_rag = (
            ComponentRelationRAG(
                source_root=config.source_root,
                seeds_dir=self.paths.seeds_dir,
                official_tests=self.official_tests,
                topology=self.topology,
                mode=config.component_rag_mode,
                max_snippets=config.rag_max_snippets,
                snippet_window=config.rag_snippet_window,
            )
            if config.enable_component_rag
            else None
        )
        self.formula_store = FormulaStore(self.paths.formulas_file)
        self.formula_service = FormulaService(
            store=self.formula_store,
            heuristic=HeuristicFormulaExtractor(self.topology),
            llm=LLMFormulaExtractor(
                api_key=config.api_key if config.use_llm else None,
                model=config.model,
                base_url=config.base_url,
            ),
        )
        if config.use_llm and not config.prepare_only and not self.formula_service.llm.available:
            raise RuntimeError("LLM backend could not initialize; check the SDK, credentials and base URL")
        self.template_builder = TemplateBuilder(self.rng)
        self.runner = GazeboRunner(
            erb_binary=config.erb_binary,
            gz_binary=config.gz_binary,
            timeout_sec=config.timeout_sec,
        )
        self.coverage = CoverageTracker(
            build_dir=config.build_dir,
            coverage_dir=self.paths.coverage_dir,
            coverage_log_file=self.paths.coverage_log_file,
            lcov_binary=config.lcov_binary,
            timeout_sec=max(config.timeout_sec, 60),
        )
        self.crash_store = CrashStore(
            raw_dir=self.paths.raw_crashes_dir,
            unique_dir=self.paths.unique_crashes_dir,
            existing_dir=self.paths.existing_crashes_dir,
        )
        self.seed_profile_cache: dict[Path, dict[str, Any]] = {}
        self.corpus_profile_cache: dict[Path, dict[str, Any]] = {}
        self.crash_similarity_profiles: list[dict[str, Any]] = []
        self.crash_profile_keys: set[str] = set()
        self.selection_stats: dict[str, int] = {
            "similarity_rejections": 0,
            "fallback_selections": 0,
            "accepted_candidates": 0,
        }
        self.source_pick_counts: dict[str, int] = {}
        self.crash_stats: dict[str, int] = {
            "crashes": 0,
            "duplicate_crashes": 0,
            "new_unique_crashes": 0,
        }
        self.run_started_at = int(time.time())
        self.deadline = time.monotonic() + config.duration if config.duration else None
        self.outcome_counts: dict[str, int] = {}
        if self.formula_service.llm:
            self.formula_service.llm.deadline = self.deadline
        self.pre_run_crash_snapshot = self._snapshot_crash_counts()
        self._load_existing_crash_profiles()

        self.lifecycle = LifecycleRunner(self.paths.base_dir, self.paths.artifacts_dir, config.timeout_sec, config.source_root) if not config.prepare_only else None
        if self.lifecycle:
            self.lifecycle.build(self.deadline)

        self.total_executions = 0
        self.stagnation_counter = 0
        self.max_coverage_lines = 0
        if not config.prepare_only:
            self.max_coverage_lines = self._capture_coverage(self.total_executions)

    def run(self) -> int:
        start_time = time.time()
        iteration = 0

        while True:
            if self.config.duration and time.time() - start_time > self.config.duration:
                LOGGER.info("Time budget reached, stopping.")
                break

            aggressive = self.stagnation_counter >= self.config.stagnation_threshold
            source_kind, source_path = self._choose_source()
            if source_path is None:
                LOGGER.error("No usable seeds or corpus entries were found.")
                return 1

            LOGGER.info(
                "Iteration %s | source=%s | target=%s | aggressive=%s",
                iteration + 1,
                source_kind,
                source_path.name,
                aggressive,
            )

            if source_kind == "corpus":
                template = source_path.read_text(encoding="utf-8")
                label = source_path.stem
                summary = ["reused cached template"]
            else:
                seed_content = source_path.read_text(encoding="utf-8", errors="replace")
                seed_manifest = self.topology.analyze(seed_content)
                seed_report = self.official_tests.compare_scene(source_path.name, seed_content)
                preparation_rag = self._build_rag_context(source_path.name, seed_manifest, seed_report)
                if source_path.name not in self.prepared_formulas:
                    self.prepared_formulas[source_path.name] = self.formula_service.get_or_extract(
                        source_name(source_path),
                        seed_content,
                        refresh=self.config.refresh_formulas,
                        cache_namespace=f"{self.config.model}:{self.config.base_url}:{self.config.component_rag_mode if self.component_rag else 'no-rag'}",
                        retrieval_context=preparation_rag,
                    )
                formula_context = self.prepared_formulas[source_path.name]
                build_result = self.template_builder.build(
                    seed_name=source_path.name,
                    seed_content=seed_content,
                    formula_context=formula_context,
                    aggressive=aggressive,
                )
                template = build_result.erb
                label = source_path.stem
                summary = build_result.mutation_summary
                (self.paths.reports_dir / f"{label}_mutation_plan.json").write_text(json.dumps(build_result.mutation_plan, indent=2))

            LOGGER.info("Mutation summary: %s", "; ".join(summary))
            valuable = self._exercise_template(
                template=template,
                label=label,
                source_kind=source_kind,
                source_path=source_path,
            )
            old_priority = self.template_priorities.get(str(source_path), 1.0)
            self.template_priorities[str(source_path)] = min(50.0, old_priority * 1.5) if valuable else max(0.1, old_priority * 0.8)
            if not valuable:
                self.stagnation_counter += 1
                LOGGER.debug("No new gain detected. Stagnation=%s", self.stagnation_counter)
            else:
                self.stagnation_counter = 0

            iteration += 1
            if self.config.once:
                break

        classification_summary = self.crash_store.classify_existing_against_dart(self.paths.dart_repo_dir)
        self._save_session_summary(
            started_at=self.run_started_at,
            finished_at=int(time.time()),
            iterations=iteration,
            classification_summary=classification_summary,
        )
        return 0

    def _load_existing_crash_profiles(self) -> None:
        for artifact in self.crash_store.iter_crash_artifacts(include_raw=False):
            metadata = artifact.get("metadata", {})
            if not isinstance(metadata, dict):
                continue
            manifest = metadata.get("manifest", {})
            if not isinstance(manifest, dict) or not manifest:
                continue
            label = str(metadata.get("reason") or artifact.get("path"))
            self._register_crash_profile(
                label=label,
                manifest=manifest,
                source_kind=str(artifact.get("bucket", "existing")),
            )

    def _snapshot_crash_counts(self) -> dict[str, int]:
        def count_dirs(root: Path, recursive: bool = False) -> int:
            if not root.exists():
                return 0
            if not recursive:
                return len(
                    [
                        path
                        for path in root.iterdir()
                        if path.is_dir() and (path / "error.log").exists() and (path / "crash.sdf").exists()
                    ]
                )
            seen: set[Path] = set()
            for log_path in root.rglob("error.log"):
                parent = log_path.parent
                if (parent / "crash.sdf").exists():
                    seen.add(parent)
            return len(seen)

        return {
            "raw": count_dirs(self.paths.raw_crashes_dir, recursive=False),
            "unique": count_dirs(self.paths.unique_crashes_dir, recursive=False),
            "existing_total": count_dirs(self.paths.existing_crashes_dir, recursive=True),
            "existing_assert": count_dirs(self.paths.existing_assert_crashes_dir, recursive=False),
            "existing_guarded": count_dirs(self.paths.existing_guarded_crashes_dir, recursive=False),
        }

    @staticmethod
    def _manifest_feature_set(manifest: dict[str, Any]) -> set[str]:
        features: set[str] = set()
        for key in ("interaction_edges", "keywords", "motifs"):
            for item in manifest.get(key, []):
                if isinstance(item, str) and item:
                    features.add(f"{key}:{item}")

        for key in ("worlds", "models"):
            for item in manifest.get(key, []):
                if isinstance(item, str) and item:
                    features.add(f"{key}:{item}")

        for plugin in manifest.get("plugins", []):
            if not isinstance(plugin, dict):
                continue
            for subkey in ("name", "filename"):
                value = plugin.get(subkey)
                if isinstance(value, str) and value:
                    features.add(f"plugin:{subkey}:{value}")

        for physics in manifest.get("physics", []):
            if not isinstance(physics, dict):
                continue
            physics_type = physics.get("type")
            if isinstance(physics_type, str) and physics_type:
                features.add(f"physics:{physics_type}")

        return features

    def _build_profile(
        self,
        label: str,
        manifest: dict[str, Any],
        source_kind: str,
    ) -> dict[str, Any] | None:
        if not manifest:
            return None
        features = self._manifest_feature_set(manifest)
        if not features:
            return None
        signature = str(manifest.get("signature") or label)
        return {
            "label": label,
            "source_kind": source_kind,
            "signature": signature,
            "manifest": manifest,
            "features": features,
        }

    def _register_crash_profile(
        self,
        label: str,
        manifest: dict[str, Any],
        source_kind: str,
    ) -> None:
        profile = self._build_profile(label=label, manifest=manifest, source_kind=source_kind)
        if profile is None:
            return
        key = f"{profile['source_kind']}::{profile['signature']}"
        if key in self.crash_profile_keys:
            return
        self.crash_profile_keys.add(key)
        self.crash_similarity_profiles.append(profile)

    def _load_seed_profile(self, seed_path: Path) -> dict[str, Any] | None:
        cached = self.seed_profile_cache.get(seed_path)
        if cached is not None:
            return cached
        try:
            content = seed_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        manifest = self.topology.analyze(content)
        profile = self._build_profile(label=seed_path.name, manifest=manifest, source_kind="seed")
        if profile is not None:
            self.seed_profile_cache[seed_path] = profile
        return profile

    def _load_corpus_profile(self, corpus_path: Path) -> dict[str, Any] | None:
        cached = self.corpus_profile_cache.get(corpus_path)
        if cached is not None:
            return cached

        metadata_path = corpus_path.with_suffix(".json")
        metadata: dict[str, Any] = {}
        try:
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            metadata = {}
        manifest = metadata.get("manifest", {})
        if not isinstance(manifest, dict) or not manifest:
            try:
                content = corpus_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return None
            manifest = self.topology.analyze(content)

        profile = self._build_profile(label=corpus_path.stem, manifest=manifest, source_kind="corpus")
        if profile is not None:
            self.corpus_profile_cache[corpus_path] = profile
        return profile

    @staticmethod
    def _profile_similarity(left: dict[str, Any], right: dict[str, Any]) -> float:
        left_features = set(left.get("features", set()))
        right_features = set(right.get("features", set()))
        if not left_features or not right_features:
            return 0.0
        intersection = len(left_features & right_features)
        union = len(left_features | right_features)
        if union == 0:
            return 0.0
        return intersection / union

    def _candidate_profile(self, source_kind: str, path: Path) -> dict[str, Any] | None:
        if source_kind == "seed":
            return self._load_seed_profile(path)
        if source_kind == "corpus":
            return self._load_corpus_profile(path)
        return None

    def _max_crash_similarity(self, source_kind: str, path: Path) -> dict[str, Any] | None:
        if not self.config.avoid_crash_similar_sources:
            return None
        profile = self._candidate_profile(source_kind, path)
        if profile is None or not self.crash_similarity_profiles:
            return None

        best_match: dict[str, Any] | None = None
        best_score = -1.0
        for crash_profile in self.crash_similarity_profiles:
            score = self._profile_similarity(profile, crash_profile)
            if score <= best_score:
                continue
            best_score = score
            best_match = {
                "score": score,
                "candidate": profile,
                "crash_profile": crash_profile,
            }
        return best_match

    @staticmethod
    def _candidate_key(source_kind: str, path: Path) -> str:
        return f"{source_kind}:{path.resolve()}"

    def _record_source_pick(self, source_kind: str, path: Path) -> None:
        key = f"{source_kind}:{path.name}"
        self.source_pick_counts[key] = self.source_pick_counts.get(key, 0) + 1

    def _fallback_source_choice(
        self,
        seed_files: list[Path],
        corpus_files: list[Path],
    ) -> tuple[str, Path | None]:
        candidates: list[tuple[str, Path]] = [("seed", path) for path in seed_files]
        candidates.extend(("corpus", path) for path in corpus_files)
        if not candidates:
            return "seed", None

        best_choice: tuple[str, Path] | None = None
        best_score = 2.0
        for source_kind, path in candidates:
            similarity = self._max_crash_similarity(source_kind, path)
            score = float(similarity.get("score", 0.0)) if similarity else 0.0
            if best_choice is None or score < best_score:
                best_choice = (source_kind, path)
                best_score = score

        if best_choice is not None:
            self.selection_stats["fallback_selections"] += 1
        return best_choice or ("seed", None)

    def _save_session_summary(
        self,
        started_at: int,
        finished_at: int,
        iterations: int,
        classification_summary: dict[str, Any],
    ) -> None:
        post_counts = self._snapshot_crash_counts()
        summary = {
            "started_at": started_at,
            "finished_at": finished_at,
            "duration_sec": finished_at - started_at,
            "iterations": iterations,
            "total_executions": self.total_executions,
            "max_coverage_lines": self.max_coverage_lines,
            "initial_outcomes": self.outcome_counts,
            "completed_interactions": len(self.lifecycle.completed) if self.lifecycle else 0,
            "lifecycle_enabled": self.lifecycle is not None,
            "selection_stats": self.selection_stats,
            "source_pick_counts": self.source_pick_counts,
            "template_priorities": self.template_priorities,
            "crash_stats": self.crash_stats,
            "crash_similarity_profile_count": len(self.crash_similarity_profiles),
            "crash_counts_before": self.pre_run_crash_snapshot,
            "crash_counts_after": post_counts,
            "crash_counts_delta": {
                key: post_counts.get(key, 0) - self.pre_run_crash_snapshot.get(key, 0)
                for key in post_counts
            },
            "classification_summary": classification_summary,
            "component_rag_enabled": self.config.enable_component_rag,
            "component_rag_mode": self.config.component_rag_mode,
            "similarity_filter_enabled": self.config.avoid_crash_similar_sources,
            "similarity_threshold": self.config.crash_similarity_threshold,
        }
        target = self.paths.reports_dir / f"fuzz_session_{started_at}.json"
        target.write_text(
            json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        LOGGER.info("Fuzz session summary saved to %s", target)

    def _choose_source(self) -> tuple[str, Path | None]:
        if self.config.seed_path:
            return "seed", self.config.seed_path

        corpus_files = sorted(self.paths.corpus_dir.glob("*.erb"))
        seed_files = sorted(self.paths.seeds_dir.glob("*.sdf"))
        if not seed_files and not corpus_files:
            return "seed", None

        max_attempts = max(1, self.config.source_selection_retries)
        attempted: set[str] = set()
        candidate_count = len(seed_files) + len(corpus_files)
        for _ in range(max_attempts):
            if corpus_files and (not seed_files or self.rng.random() < 0.45):
                source_kind, source_path = "corpus", self.rng.choices(corpus_files, weights=[self.template_priorities.get(str(p), 1.0) for p in corpus_files], k=1)[0]
            elif seed_files:
                source_kind, source_path = "seed", self.rng.choices(seed_files, weights=[self.template_priorities.get(str(p), 1.0) for p in seed_files], k=1)[0]
            else:
                source_kind, source_path = "corpus", self.rng.choices(corpus_files, weights=[self.template_priorities.get(str(p), 1.0) for p in corpus_files], k=1)[0]

            candidate_key = self._candidate_key(source_kind, source_path)
            if candidate_key in attempted:
                if len(attempted) >= candidate_count:
                    break
                continue
            attempted.add(candidate_key)
            similarity = self._max_crash_similarity(source_kind, source_path)
            if similarity and float(similarity.get("score", 0.0)) >= self.config.crash_similarity_threshold:
                crash_profile = similarity.get("crash_profile", {})
                LOGGER.info(
                    "Skipping %s %s due to high crash similarity %.3f with %s",
                    source_kind,
                    source_path.name,
                    float(similarity["score"]),
                    crash_profile.get("label", "unknown"),
                )
                self.selection_stats["similarity_rejections"] += 1
                continue

            self.selection_stats["accepted_candidates"] += 1
            self._record_source_pick(source_kind, source_path)
            return source_kind, source_path

        source_kind, source_path = self._fallback_source_choice(seed_files, corpus_files)
        if source_path is not None:
            self.selection_stats["accepted_candidates"] += 1
            self._record_source_pick(source_kind, source_path)
        return source_kind, source_path

    def _exercise_template(
        self,
        template: str,
        label: str,
        source_kind: str,
        source_path: Path,
    ) -> bool:
        valuable = False
        rendered_count = 0
        executed_count = 0

        for inner_index in range(self.config.inner_loop_count):
            if self.deadline is not None and time.monotonic() >= self.deadline:
                break
            output_stem = f"{label}_{int(time.time() * 1000)}_{inner_index}"
            output_path = self.paths.generated_dir / f"{output_stem}.sdf"
            seed_value = int(time.time() * 1000) + inner_index

            render_ok, render_error = self.runner.render_erb(template, output_path, seed_value)
            if not render_ok:
                LOGGER.warning("ERB render failed for %s: %s", output_path.name, render_error)
                self._cleanup_generated(output_path)
                continue

            if output_path.stat().st_size > self.config.max_sdf_size_bytes:
                LOGGER.warning("Skipping oversized SDF: %s", output_path.name)
                self._cleanup_generated(output_path)
                continue

            rendered_count += 1
            try:
                import xml.etree.ElementTree as ET
                ET.fromstring(output_path.read_text())
                if not self.template_builder.structure_matches(template, output_path.read_text()):
                    raise ET.ParseError("rendered hierarchy differs from compiled template")
            except (ET.ParseError, OSError):
                self.outcome_counts["generation_error"] = self.outcome_counts.get("generation_error", 0) + 1
                self._cleanup_generated(output_path)
                continue

            if self.config.prepare_only:
                LOGGER.info("Prepare-only mode completed for %s", output_path.name)
                self._cleanup_generated(output_path)
                return False

            initial_result = None
            if self.lifecycle:
                initial_result = self.lifecycle.execute(output_path, dict(sequence="initial", target="", warmup=self.config.sim_iterations_fast, observation=self.config.lifecycle_observation_steps), self.deadline)
                return_code, stdout, stderr = initial_result["return_code"], initial_result["stdout"], initial_result["stderr"]
            else:
                return_code, stdout, stderr = self.runner.run_simulation(output_path, self.config.sim_iterations_fast)
            self.total_executions += 1
            executed_count += 1
            scene_coverage = self._capture_coverage(self.total_executions)
            if scene_coverage > self.max_coverage_lines:
                valuable = valuable or scene_coverage - self.max_coverage_lines >= self.config.min_cov_increase
                self.max_coverage_lines = scene_coverage
            logs = f"SMIGFUZZ_PROCESS_RETURN_CODE={return_code}\n{stdout}\n{stderr}"

            outcome = initial_result["outcome"] if initial_result else classify_execution(return_code, stdout, stderr)
            self.outcome_counts[outcome] = self.outcome_counts.get(outcome, 0) + 1
            if outcome == "crash":
                LOGGER.error("Crash detected for %s with return code %s", output_path.name, return_code)
                crash_result = self.crash_store.save(
                    output_path,
                    reason=f"{source_kind}:{label} inner={inner_index} return_code={return_code}",
                    logs=logs,
                    manifest={"execution": initial_result} if initial_result else None,
                )
                self.crash_stats["crashes"] += 1
                if crash_result.get("duplicate"):
                    self.crash_stats["duplicate_crashes"] += 1
                else:
                    self.crash_stats["new_unique_crashes"] += 1
                    valuable = True
                source_profile = self._candidate_profile(source_kind, source_path)
                if source_profile is not None:
                    self._register_crash_profile(
                        label=f"{source_kind}:{label}",
                        manifest=source_profile.get("manifest", {}),
                        source_kind=source_kind,
                    )
                self._cleanup_generated(output_path)
                continue

            if outcome != "completed":
                self._cleanup_generated(output_path)
                continue

            try:
                rendered_content = output_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                rendered_content = ""
            if not rendered_content:
                self._cleanup_generated(output_path)
                continue

            manifest = self.topology.analyze(rendered_content)
            self._save_manifest(output_stem, manifest, source_kind)
            if self.lifecycle:
                attempted = 0
                for candidate in candidates(rendered_content, self.config.sim_iterations_fast, self.config.lifecycle_observation_steps):
                    if candidate["signature"] in self.lifecycle.completed:
                        continue
                    if attempted >= self.config.lifecycle_max_candidates or (self.deadline and time.monotonic() >= self.deadline):
                        break
                    attempted += 1
                    result = self.lifecycle.execute(output_path, candidate, self.deadline)
                    self.total_executions += 1
                    valuable = valuable or result["observation_reached"]
                    if result["outcome"] == "crash":
                        crash = self.crash_store.save(output_path, reason="lifecycle:" + candidate["signature"], logs=f"SMIGFUZZ_PROCESS_RETURN_CODE={result['return_code']}\n" + result["stdout"] + "\n" + result["stderr"], manifest={**manifest, "interaction": candidate, "execution": result})
                        self.crash_stats["crashes"] += 1
                        self.crash_stats["duplicate_crashes" if crash["duplicate"] else "new_unique_crashes"] += 1
                        valuable = valuable or not crash["duplicate"]


            self._save_corpus(template, label, manifest)

            lifecycle_coverage = self._capture_coverage(self.total_executions)
            best_coverage = max(scene_coverage, lifecycle_coverage)
            if best_coverage > self.max_coverage_lines:
                diff = best_coverage - self.max_coverage_lines
                self.max_coverage_lines = best_coverage
                LOGGER.info(
                    "Coverage improved to %s (+%s) for %s",
                    best_coverage,
                    diff,
                    output_path.name,
                )
                if diff >= self.config.min_cov_increase:
                    valuable = True

            self._cleanup_generated(output_path)

        LOGGER.info(
            "Completed %s/%s template instantiations for %s (%s executed, valuable=%s)",
            rendered_count,
            self.config.inner_loop_count,
            label,
            executed_count,
            valuable,
        )
        return valuable

    def _capture_coverage(self, execution: int) -> int:
        if self.deadline:
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                return self.max_coverage_lines
            self.coverage.timeout_sec = min(self.config.timeout_sec, remaining)
        return self.coverage.capture(execution)

    def _build_rag_context(
        self,
        scene_name: str,
        scene_manifest: dict[str, object],
        coverage_report: dict[str, object],
    ) -> dict[str, object] | None:
        if not self.component_rag:
            return None
        return self.component_rag.retrieve(
            scene_name=scene_name,
            scene_manifest=scene_manifest,
            coverage_report=coverage_report,
            top_k=self.config.rag_top_k,
            max_context_chars=self.config.rag_max_context_chars,
        )

    def _save_manifest(
        self,
        stem: str,
        manifest: dict[str, object],
        source_kind: str,
    ) -> None:
        payload = {
            "source_kind": source_kind,
            "saved_at": int(time.time()),
            "manifest": manifest,
        }
        target = self.paths.manifests_dir / f"{stem}.json"
        target.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )


    def _save_corpus(
        self,
        template: str,
        label: str,
        manifest: dict[str, object] | None,
    ) -> None:
        timestamp = int(time.time())
        signature = "nosig"
        if manifest and isinstance(manifest.get("signature"), str):
            signature = str(manifest["signature"])

        stem = f"{label}_{signature}_{timestamp}"
        template_path = self.paths.corpus_dir / f"{stem}.erb"
        metadata_path = self.paths.corpus_dir / f"{stem}.json"

        if template_path.exists():
            return

        template_path.write_text(template, encoding="utf-8")
        metadata_path.write_text(
            json.dumps(
                {
                    "saved_at": timestamp,
                    "signature": signature,
                    "manifest": manifest or {},
                },
                indent=2,
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )
        LOGGER.info("Saved reusable template to corpus: %s", template_path.name)


    @staticmethod
    def _cleanup_generated(output_path: Path) -> None:
        erb_path = output_path.with_suffix(output_path.suffix + ".erb")
        if output_path.exists():
            output_path.unlink()
        if erb_path.exists():
            erb_path.unlink()



def source_name(path: Path) -> str:
    return path.name


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="SMIGFuzz: structure-preserving semantic mutation and interaction-guided fuzzing."
    )
    parser.add_argument("--check", action="store_true", help="Check dependencies and compile/run a native Jetty warm-up; do not start a campaign")
    parser.add_argument("-t", "--time", type=int, default=None, help="Run time in seconds")
    parser.add_argument("--once", action="store_true", help="Run a single outer iteration")
    parser.add_argument("--seed", type=Path, default=None, help="Use a specific seed file")
    parser.add_argument("--no-llm", action="store_true", help="Disable LLM enrichment")
    parser.add_argument(
        "--refresh-formulas",
        action="store_true",
        help="Recompute formula context even if cached",
    )
    parser.add_argument(
        "--prepare-only",
        action="store_true",
        help="Generate, render and validate a template without running the simulator",
    )
    parser.add_argument("--inner-loop", type=int, default=20, help="Template re-instantiation count")
    parser.add_argument("--iterations", type=int, default=120, help="Gazebo simulation iterations")
    parser.add_argument("--timeout", type=int, default=120, help="Simulation timeout in seconds")
    parser.add_argument(
        "--build-dir",
        type=Path,
        default=DEFAULT_BUILD_DIR,
        help="Coverage build directory",
    )
    parser.add_argument(
        "--workspace-root",
        type=Path,
        default=DEFAULT_WORKSPACE_ROOT,
        help="Gazebo workspace root",
    )
    parser.add_argument(
        "--source-root",
        type=Path,
        default=DEFAULT_SOURCE_ROOT,
        help="Source tree used to index official tests",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        help="Logging level (DEBUG, INFO, WARNING, ERROR)",
    )
    parser.add_argument(
        "--enable-component-rag",
        action="store_true",
        help="Enable component-relation retrieval and inject the retrieved context into LLM prompts.",
    )
    parser.add_argument(
        "--component-rag-mode",
        choices=("graph", "hybrid"),
        default="graph",
        help="RAG retrieval mode: graph summaries only, or graph plus snippet retrieval.",
    )
    parser.add_argument(
        "--rag-top-k",
        type=int,
        default=5,
        help="Maximum number of retrieved relation documents to keep when component RAG is enabled.",
    )
    parser.add_argument(
        "--rag-max-context-chars",
        type=int,
        default=2400,
        help="Maximum prompt characters reserved for retrieved relation snippets.",
    )
    parser.add_argument(
        "--rag-max-snippets",
        type=int,
        default=3,
        help="Maximum number of retrieved code or scene snippets to keep in hybrid RAG mode.",
    )
    parser.add_argument(
        "--rag-snippet-window",
        type=int,
        default=5,
        help="Line window radius used when extracting snippet candidates for hybrid RAG mode.",
    )
    parser.add_argument(
        "--disable-crash-similarity-filter",
        action="store_true",
        help="Disable source reselection based on similarity to previously crashed scenes.",
    )
    parser.add_argument(
        "--crash-similarity-threshold",
        type=float,
        default=0.72,
        help="Skip a seed or corpus entry when its topology similarity to a known crash meets or exceeds this threshold.",
    )
    parser.add_argument(
        "--source-selection-retries",
        type=int,
        default=8,
        help="Maximum reselection attempts before falling back to the lowest-similarity source.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    paths = PathConfig()

    config = RunConfig(
        duration=args.time,
        once=args.once,
        seed_path=args.seed.resolve() if args.seed else None,
        use_llm=not args.no_llm,
        refresh_formulas=args.refresh_formulas,
        prepare_only=args.prepare_only,
        inner_loop_count=args.inner_loop,
        sim_iterations_fast=args.iterations,
        timeout_sec=args.timeout,
        workspace_root=args.workspace_root.resolve(),
        source_root=args.source_root.resolve(),
        build_dir=args.build_dir.resolve(),
        enable_component_rag=args.enable_component_rag,
        component_rag_mode=args.component_rag_mode,
        rag_top_k=args.rag_top_k,
        rag_max_context_chars=args.rag_max_context_chars,
        rag_max_snippets=args.rag_max_snippets,
        rag_snippet_window=args.rag_snippet_window,
        avoid_crash_similar_sources=not args.disable_crash_similarity_filter,
        crash_similarity_threshold=args.crash_similarity_threshold,
        source_selection_retries=args.source_selection_retries,
    )

    if config.seed_path and not config.seed_path.exists():
        parser.error(f"Seed file does not exist: {config.seed_path}")

    if config.inner_loop_count < 1 or config.sim_iterations_fast < 1 or config.timeout_sec < 1 or (config.duration is not None and config.duration < 1):
        parser.error("time, timeout, inner-loop and iterations must be positive")
    from .checks import validate_environment, native_check
    errors = validate_environment(paths, config)
    if errors:
        parser.error("Environment check failed:\n  " + "\n  ".join(errors))
    if args.check:
        if config.prepare_only:
            parser.error("--check runs the native harness; omit --prepare-only")
        try:
            evidence = native_check(paths, config)
        except (OSError, RuntimeError, TimeoutError, subprocess.SubprocessError) as error:
            parser.error(str(error))
        print(f"Environment and native warm-up passed. Evidence: {evidence}")
        print("API key presence was checked; provider authentication was not tested.")
        return 0
    configure_logging(paths.logs_dir / "smigfuzz.log", args.log_level)
    try:
        fuzzer = SMIGFuzzer(paths, config)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        parser.error(str(error))
    return fuzzer.run()
