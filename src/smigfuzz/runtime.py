from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import time
from pathlib import Path
from typing import Any


LOGGER = logging.getLogger("smigfuzz.runtime")
ASSERTION_RE = re.compile(r"Assertion\s*`([^']+)'")
HEX_ADDR_RE = re.compile(r"0x[0-9a-fA-F]+")
NUMBER_RE = re.compile(r"\b[0-9]{2,}\b")
DART_FIRST_LINE_RE = re.compile(
    r"^[^:]+:\s+(?P<path>(?:\./)?dart/[A-Za-z0-9_./-]+\.(?:c|cc|cpp|cxx|h|hh|hpp)):(?P<line>\d+):"
)
ASSERT_IN_SOURCE_RE = re.compile(r"\b(?:assert|DART_ASSERT)\s*\(")
STACK_ASSERT_LINE_RE = re.compile(
    r"^[^:]+:\s+"
    r"(?P<path>(?:\./)?dart/[A-Za-z0-9_./-]+\.(?:c|cc|cpp|cxx|h|hh|hpp)):"
    r"(?P<line>\d+):\s+"
    r"(?P<symbol>.+?):\s+"
    r"Assertion\s*`(?P<assert_expr>[^']+)'\s+failed\."
)
IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
FUNCTION_TOKEN_RE = re.compile(r"([A-Za-z_~][A-Za-z0-9_:~]*)\s*\([^)]*\)\s*$")
CONTROL_FLOW_TOKENS = {
    "if",
    "for",
    "while",
    "return",
    "const",
    "bool",
    "virtual",
    "void",
    "int",
    "double",
    "float",
    "true",
    "false",
}


def normalize_stack_text(logs: str) -> tuple[bool, str, str]:
    has_assert = "Assertion `" in logs
    assert_expr = ""
    match = ASSERTION_RE.search(logs)
    if match:
        assert_expr = match.group(1).strip()

    stack_start = logs.find("Stack trace (most recent call last):")
    normalized_stack = ""
    if stack_start != -1:
        stack_text = logs[stack_start:].splitlines()[1:]
        norm_lines = []
        for line in stack_text:
            line = HEX_ADDR_RE.sub("0xADDR", line)
            line = NUMBER_RE.sub("N", line)
            norm_lines.append(line.strip())
        normalized_stack = "\n".join(norm_lines).strip()

    return has_assert, assert_expr, normalized_stack


def clean_log_output(logs: str) -> str:
    lines = logs.splitlines()
    kept_lines: list[str] = []
    stack_start_idx = -1

    for index, line in enumerate(lines):
        if "Stack trace (most recent call last):" in line:
            stack_start_idx = index
            break
        if "Assertion" in line and "failed" in line:
            kept_lines.append(line)
        if "Segmentation fault" in line:
            kept_lines.append(line)

    if stack_start_idx != -1:
        kept_lines.extend(lines[stack_start_idx:])

    cleaned = "\n".join(kept_lines).strip()
    if cleaned:
        return cleaned
    return logs[-1000:].strip()


def classify_execution(return_code: int, stdout: str = "", stderr: str = "") -> str:
    """Keep infrastructure/rejection outcomes out of the target-crash oracle."""
    logs = stdout + "\n" + stderr
    if re.search(r"Segmentation fault|Assertion[^\n]*(?:failed|failure)|ERROR: (?:AddressSanitizer|LeakSanitizer)|SUMMARY: (?:AddressSanitizer|UndefinedBehaviorSanitizer)|runtime error:", logs, re.IGNORECASE):
        return "crash"
    if return_code in (-4, -6, -7, -8, -11, 132, 134, 135, 136, 139):
        return "crash"
    if return_code == 124:
        return "timeout"
    if return_code in (-9, -15, -2, 137, 143, 130):
        return "interrupted"
    if return_code in (126, 127):
        return "infrastructure_error"
    return "completed" if return_code == 0 else "rejected"


class GazeboRunner:
    def __init__(self, erb_binary: str, gz_binary: str, timeout_sec: int) -> None:
        self.erb_binary = erb_binary
        self.gz_binary = gz_binary
        self.timeout_sec = timeout_sec
        self.has_sdf_subcommand = self._detect_sdf_subcommand()

    def _detect_sdf_subcommand(self) -> bool:
        try:
            proc = subprocess.run(
                [self.gz_binary, "--commands"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=10,
            )
        except Exception:
            return False

        combined = f"{proc.stdout}\n{proc.stderr}".lower()
        return "sdf" in combined.split()

    def render_erb(
        self,
        erb_content: str,
        output_path: Path,
        seed: int,
    ) -> tuple[bool, str | None]:
        template_path = output_path.with_suffix(output_path.suffix + ".erb")
        template_path.write_text(erb_content, encoding="utf-8")

        env = os.environ.copy()
        env["SEED"] = str(seed)

        try:
            with output_path.open("w", encoding="utf-8") as handle:
                subprocess.run(
                    [self.erb_binary, str(template_path)],
                    stdout=handle,
                    stderr=subprocess.PIPE,
                    text=True,
                    env=env,
                    check=True,
                )
            return True, None
        except FileNotFoundError:
            return False, f"Missing ERB runtime: {self.erb_binary}"
        except subprocess.CalledProcessError as exc:
            return False, exc.stderr

    def validate_sdf(self, sdf_path: Path) -> tuple[bool, str | None]:
        if not self.has_sdf_subcommand:
            return True, (
                "The current Gazebo CLI does not advertise the 'sdf' subcommand. "
                "Skipping standalone validation and relying on runtime execution instead."
            )

        try:
            proc = subprocess.run(
                [self.gz_binary, "sdf", "-k", str(sdf_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
        except FileNotFoundError:
            return False, f"Missing Gazebo binary: {self.gz_binary}"

        combined = f"{proc.stderr}\n{proc.stdout}".strip()
        if "List of available commands:" in combined and "Use 'gz help <command>'" in combined:
            return True, (
                "The current Gazebo CLI routed 'gz sdf' to the top-level help output. "
                "Skipping standalone validation and relying on runtime execution instead."
            )

        if proc.returncode != 0:
            return False, f"{proc.stderr}\n{proc.stdout}".strip()
        return True, None

    def run_simulation(
        self,
        sdf_path: Path,
        iterations: int,
    ) -> tuple[int, str, str]:
        try:
            proc = subprocess.Popen(
                [
                    self.gz_binary,
                    "sim",
                    "-r",
                    "-s",
                    "--iterations",
                    str(iterations),
                    str(sdf_path),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
        except FileNotFoundError:
            return 127, "", f"Missing Gazebo binary: {self.gz_binary}"

        try:
            stdout, stderr = proc.communicate(timeout=self.timeout_sec)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            stdout, stderr = proc.communicate()
            return 124, stdout, stderr
        return proc.returncode, stdout, stderr


class CoverageTracker:
    def __init__(
        self,
        build_dir: Path,
        coverage_dir: Path,
        coverage_log_file: Path,
        lcov_binary: str,
        timeout_sec: int = 20,
    ) -> None:
        self.build_dir = build_dir
        self.coverage_dir = coverage_dir
        self.coverage_log_file = coverage_log_file
        self.lcov_binary = lcov_binary
        self.timeout_sec = timeout_sec
        self.coverage_dir.mkdir(parents=True, exist_ok=True)
        if not self.coverage_log_file.exists():
            self.coverage_log_file.write_text("timestamp,execution,covered_lines\n", encoding="utf-8")

    def reset(self) -> bool:
        if not self.build_dir.exists():
            return False
        if shutil.which(self.lcov_binary) is None:
            return False

        try:
            subprocess.run(
                [
                    self.lcov_binary,
                    "--zerocounters",
                    "--directory",
                    str(self.build_dir),
                    "--ignore-errors",
                    "mismatch,negative,empty,source",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
                timeout=self.timeout_sec,
            )
        except Exception as exc:
            LOGGER.warning("Coverage reset failed: %s", exc)
            return False

        for gcda_path in self.build_dir.rglob("*.gcda"):
            try:
                gcda_path.unlink()
            except OSError:
                continue

        info_file = self.coverage_dir / "lcov.info"
        if info_file.exists():
            info_file.unlink()
        self.coverage_log_file.write_text("timestamp,execution,covered_lines\n", encoding="utf-8")
        return True

    def capture(self, execution_count: int) -> int:
        if not self.build_dir.exists():
            return 0
        if shutil.which(self.lcov_binary) is None:
            return 0

        info_file = self.coverage_dir / "lcov.info"

        try:
            subprocess.run(
                [
                    self.lcov_binary,
                    "--capture",
                    "--directory",
                    str(self.build_dir),
                    "--output-file",
                    str(info_file),
                    "--ignore-errors",
                    "mismatch,negative,empty,source",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=self.timeout_sec,
            )

            result = subprocess.check_output(
                [self.lcov_binary, "--summary", str(info_file)],
                stderr=subprocess.STDOUT,
                text=True,
                timeout=self.timeout_sec,
            )
        except Exception as exc:
            LOGGER.debug("Coverage capture skipped: %s", exc)
            return 0

        match = re.search(r"lines\.*:\s+[\d.]+\%\s+\((\d+)\s+of", result)
        if not match:
            return 0

        covered_lines = int(match.group(1))
        if covered_lines > 0:
            with self.coverage_log_file.open("a", encoding="utf-8") as handle:
                handle.write(f"{int(time.time())},{execution_count},{covered_lines}\n")
        return covered_lines






class CrashStore:
    def __init__(self, raw_dir: Path, unique_dir: Path, existing_dir: Path | None = None) -> None:
        self.raw_dir = raw_dir
        self.unique_dir = unique_dir
        self.existing_dir = existing_dir
        self.existing_assert_dir = self.existing_dir / "assert" if self.existing_dir else None
        self.existing_guarded_dir = self.existing_dir / "guarded" if self.existing_dir else None
        self.raw_dir.mkdir(parents=True, exist_ok=True)
        self.unique_dir.mkdir(parents=True, exist_ok=True)
        if self.existing_dir is not None:
            self.existing_dir.mkdir(parents=True, exist_ok=True)
        if self.existing_assert_dir is not None:
            self.existing_assert_dir.mkdir(parents=True, exist_ok=True)
        if self.existing_guarded_dir is not None:
            self.existing_guarded_dir.mkdir(parents=True, exist_ok=True)
        self.seen_signatures: set[str] = set()
        self._prime_seen_signatures()

    def _prime_seen_signatures(self) -> None:
        roots = [self.unique_dir]
        if self.existing_dir is not None:
            roots.append(self.existing_dir)

        for root in roots:
            for log_path in root.rglob("error.log"):
                try:
                    logs = log_path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                self.seen_signatures.add(self._signature(logs))

    @staticmethod
    def _iter_artifact_dirs(root: Path, recursive: bool = False) -> list[Path]:
        if not root.exists():
            return []

        if not recursive:
            return sorted(
                path
                for path in root.iterdir()
                if path.is_dir() and (path / "error.log").exists() and (path / "crash.sdf").exists()
            )

        artifacts: list[Path] = []
        seen: set[Path] = set()
        for log_path in root.rglob("error.log"):
            candidate = log_path.parent
            if candidate in seen:
                continue
            if not (candidate / "crash.sdf").exists():
                continue
            seen.add(candidate)
            artifacts.append(candidate)
        return sorted(artifacts)

    @staticmethod
    def _load_metadata(target_dir: Path) -> dict[str, Any]:
        metadata_path = target_dir / "metadata.json"
        try:
            return json.loads(metadata_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}

    @staticmethod
    def _count_artifact_dirs(root: Path, recursive: bool = False) -> int:
        return len(CrashStore._iter_artifact_dirs(root, recursive=recursive))

    def iter_crash_artifacts(self, include_raw: bool = False) -> list[dict[str, Any]]:
        artifacts: list[dict[str, Any]] = []
        roots = [
            ("unique", self.unique_dir, False),
        ]
        if self.existing_dir is not None:
            roots.append(("existing", self.existing_dir, True))
        if include_raw:
            roots.append(("raw", self.raw_dir, False))

        for bucket, root, recursive in roots:
            for artifact_dir in self._iter_artifact_dirs(root, recursive=recursive):
                metadata = self._load_metadata(artifact_dir)
                artifacts.append(
                    {
                        "bucket": bucket,
                        "path": artifact_dir,
                        "metadata": metadata,
                    }
                )
        return artifacts

    def _existing_bucket_dir(self, match_kind: str) -> Path:
        if self.existing_dir is None:
            raise RuntimeError("existing_dir is not configured")
        if match_kind == "assert" and self.existing_assert_dir is not None:
            return self.existing_assert_dir
        if self.existing_guarded_dir is not None:
            return self.existing_guarded_dir
        return self.existing_dir

    def classify_existing_against_dart(self, dart_repo_dir: Path) -> dict[str, int]:
        if not self.existing_dir:
            return {
                "classified_existing": 0,
                "existing_count": 0,
                "remaining_unique": self._count_artifact_dirs(self.unique_dir),
            }

        classified = 0
        unmatched = 0
        annotated = 0
        classified_assert = 0
        classified_guarded = 0
        re_bucketed_existing = 0
        for unique_dir in self._iter_artifact_dirs(self.unique_dir):
            log_path = unique_dir / "error.log"
            try:
                logs = log_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            match_result = self._match_dart_source_context(logs, dart_repo_dir)
            if match_result is None:
                unmatched += 1
                continue

            target_root = self._existing_bucket_dir(str(match_result.get("match_kind", "guarded")))
            target = self._move_dir(unique_dir, target_root / unique_dir.name)
            self._annotate_crash_metadata(
                target,
                logs=logs,
                classification="existing",
                match_result=match_result,
            )
            LOGGER.info(
                "Moved DART context-matched crash (%s) %s -> %s",
                match_result.get("match_kind"),
                unique_dir,
                target,
            )
            classified += 1
            if match_result.get("match_kind") == "assert":
                classified_assert += 1
            else:
                classified_guarded += 1

        for existing_dir in self._iter_artifact_dirs(self.existing_dir, recursive=True):
            log_path = existing_dir / "error.log"
            try:
                logs = log_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            match_result = self._match_dart_source_context(logs, dart_repo_dir)
            if match_result is None:
                continue

            target_root = self._existing_bucket_dir(str(match_result.get("match_kind", "guarded")))
            current_parent = existing_dir.parent.resolve()
            desired_parent = target_root.resolve()
            target_dir = existing_dir
            if current_parent != desired_parent:
                target_dir = self._move_dir(existing_dir, target_root / existing_dir.name)
                re_bucketed_existing += 1

            self._annotate_crash_metadata(
                target_dir,
                logs=logs,
                classification="existing",
                match_result=match_result,
            )
            annotated += 1

        return {
            "classified_existing": classified,
            "classified_existing_assert": classified_assert,
            "classified_existing_guarded": classified_guarded,
            "existing_count": self._count_artifact_dirs(self.existing_dir, recursive=True),
            "existing_assert_count": self._count_artifact_dirs(self.existing_assert_dir, recursive=False)
            if self.existing_assert_dir is not None
            else 0,
            "existing_guarded_count": self._count_artifact_dirs(self.existing_guarded_dir, recursive=False)
            if self.existing_guarded_dir is not None
            else 0,
            "remaining_unique": self._count_artifact_dirs(self.unique_dir),
            "existing_unmatched": unmatched,
            "existing_annotated": annotated,
            "existing_rebucketed": re_bucketed_existing,
        }

    @staticmethod
    def _source_contains_assert(source_path: Path) -> bool:
        try:
            content = source_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False
        return bool(ASSERT_IN_SOURCE_RE.search(content))

    @staticmethod
    def _parse_dart_first_line(logs: str) -> dict[str, Any] | None:
        if not logs:
            return None

        first_line = logs.splitlines()[0].strip()
        if not first_line:
            return None

        info: dict[str, Any] = {
            "first_line": first_line,
            "relative_path": "",
            "line_number": 0,
            "symbol": "",
            "symbol_key": "",
            "assert_expr": "",
            "assert_tokens": [],
        }

        detailed = STACK_ASSERT_LINE_RE.search(first_line)
        if detailed:
            info["relative_path"] = detailed.group("path").lstrip("./")
            info["line_number"] = int(detailed.group("line"))
            info["symbol"] = detailed.group("symbol").strip()
            info["assert_expr"] = detailed.group("assert_expr").strip()
        else:
            basic = DART_FIRST_LINE_RE.search(first_line)
            if not basic:
                return None
            info["relative_path"] = basic.group("path").lstrip("./")
            info["line_number"] = int(basic.group("line"))

        symbol = str(info.get("symbol", "")).strip()
        symbol_match = FUNCTION_TOKEN_RE.search(symbol)
        if symbol_match:
            info["symbol_key"] = symbol_match.group(1)

        info["assert_tokens"] = CrashStore._extract_identifier_tokens(str(info.get("assert_expr", "")))
        return info

    @staticmethod
    def _resolve_dart_source_from_first_line(logs: str, dart_repo_dir: Path) -> Path | None:
        info = CrashStore._parse_dart_first_line(logs)
        if info is None:
            return None
        return CrashStore._resolve_dart_source(info, dart_repo_dir)

    @staticmethod
    def _resolve_dart_source(info: dict[str, Any], dart_repo_dir: Path) -> Path | None:
        if not dart_repo_dir.exists():
            return None

        relative_path = str(info.get("relative_path", "")).strip()
        if not relative_path:
            return None
        exact_candidate = dart_repo_dir / relative_path
        if exact_candidate.exists():
            return exact_candidate

        relative = Path(relative_path)
        stem = CrashStore._camel_to_snake(relative.stem)
        snake_candidate = dart_repo_dir / relative.parent / f"{stem}{relative.suffix.lower()}"
        if snake_candidate.exists():
            return snake_candidate

        basename_candidates = [
            relative.name,
            f"{stem}{relative.suffix.lower()}",
        ]
        for basename in basename_candidates:
            for candidate in dart_repo_dir.rglob(basename):
                if candidate.is_file():
                    return candidate
        return None

    @staticmethod
    def _extract_identifier_tokens(expression: str) -> list[str]:
        tokens: list[str] = []
        seen: set[str] = set()
        for token in IDENTIFIER_RE.findall(expression):
            lower = token.lower()
            if lower in CONTROL_FLOW_TOKENS or len(lower) <= 1:
                continue
            if lower in seen:
                continue
            seen.add(lower)
            tokens.append(token)
        return tokens

    @staticmethod
    def _normalize_code_text(value: str) -> str:
        return re.sub(r"\s+", "", value)

    @staticmethod
    def _find_symbol_line(lines: list[str], symbol_key: str) -> int | None:
        if not symbol_key:
            return None

        exact_probe = f"{symbol_key}("
        short_probe = f"{symbol_key.rsplit('::', 1)[-1]}("
        for index, line in enumerate(lines, start=1):
            if exact_probe in line:
                return index
        for index, line in enumerate(lines, start=1):
            if short_probe in line:
                return index
        return None

    @staticmethod
    def _find_block_bounds(lines: list[str], start_line: int | None) -> tuple[int, int] | None:
        if start_line is None or start_line < 1 or start_line > len(lines):
            return None

        brace_balance = 0
        saw_open = False
        for index in range(start_line - 1, len(lines)):
            text = lines[index]
            brace_balance += text.count("{")
            if text.count("{") > 0:
                saw_open = True
            brace_balance -= text.count("}")
            if saw_open and brace_balance <= 0:
                return start_line, index + 1
        return start_line, len(lines)

    @staticmethod
    def _format_context_excerpt(lines: list[str], start_line: int, end_line: int) -> str:
        excerpt: list[str] = []
        for line_no in range(start_line, end_line + 1):
            excerpt.append(f"{line_no}: {lines[line_no - 1]}")
        return "\n".join(excerpt)

    @staticmethod
    def _match_candidate_score(
        snippet: str,
        anchor_line: int,
        current_line: int,
        assert_expr: str,
        assert_tokens: list[str],
        is_function_scope: bool,
    ) -> tuple[int, str] | None:
        normalized_snippet = CrashStore._normalize_code_text(snippet)
        normalized_expr = CrashStore._normalize_code_text(assert_expr)
        token_overlap = 0
        lower_snippet = snippet.lower()
        for token in assert_tokens:
            if token.lower() in lower_snippet:
                token_overlap += 1

        exact_expr_match = bool(normalized_expr) and normalized_expr in normalized_snippet
        assert_match = bool(ASSERT_IN_SOURCE_RE.search(snippet))
        guard_match = (
            exact_expr_match
            or (
                token_overlap >= max(2, len(assert_tokens))
                and any(marker in snippet for marker in ("<=", ">=", "<", ">", "==", "!="))
            )
            or (
                token_overlap >= max(2, len(assert_tokens) - 1)
                and any(marker in lower_snippet for marker in ("hasvalid", "skip", "warn"))
            )
        )

        if assert_match and token_overlap >= max(1, len(assert_tokens) - 1):
            kind = "assert"
        elif guard_match and token_overlap >= max(1, len(assert_tokens) - 1):
            kind = "guarded"
        else:
            return None

        distance = abs(current_line - anchor_line)
        score = 0
        if exact_expr_match:
            score += 60
        score += token_overlap * 10
        if kind == "assert":
            score += 20
        if is_function_scope:
            score += 10
        score += max(0, 25 - distance)
        return score, kind

    @staticmethod
    def _match_dart_source_context(logs: str, dart_repo_dir: Path) -> dict[str, Any] | None:
        info = CrashStore._parse_dart_first_line(logs)
        if info is None:
            return None

        source_path = CrashStore._resolve_dart_source(info, dart_repo_dir)
        if source_path is None:
            return None

        try:
            lines = source_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return None
        if not lines:
            return None

        anchor_line = int(info.get("line_number", 0)) or 1
        anchor_line = max(1, min(anchor_line, len(lines)))
        symbol_line = CrashStore._find_symbol_line(lines, str(info.get("symbol_key", "")))
        function_bounds = CrashStore._find_block_bounds(lines, symbol_line)

        search_windows: list[tuple[int, int, bool]] = [
            (max(1, anchor_line - 24), min(len(lines), anchor_line + 24), False),
        ]
        if function_bounds is not None:
            search_windows.append((function_bounds[0], function_bounds[1], True))

        assert_expr = str(info.get("assert_expr", "")).strip()
        assert_tokens = list(info.get("assert_tokens", []))
        best_match: dict[str, Any] | None = None
        seen_windows: set[tuple[int, int]] = set()
        for window_start, window_end, is_function_scope in search_windows:
            if (window_start, window_end) in seen_windows:
                continue
            seen_windows.add((window_start, window_end))
            for start_line in range(window_start, window_end + 1):
                for span in (1, 2, 3):
                    end_line = start_line + span - 1
                    if end_line > window_end:
                        break
                    snippet = "\n".join(lines[start_line - 1:end_line])
                    scored = CrashStore._match_candidate_score(
                        snippet=snippet,
                        anchor_line=anchor_line,
                        current_line=start_line,
                        assert_expr=assert_expr,
                        assert_tokens=assert_tokens,
                        is_function_scope=is_function_scope,
                    )
                    if scored is None:
                        continue
                    score, kind = scored
                    if best_match is not None and score <= int(best_match["score"]):
                        continue

                    context_start = max(1, start_line - 4)
                    context_end = min(len(lines), end_line + 4)
                    best_match = {
                        "score": score,
                        "match_kind": kind,
                        "source_path": str(source_path),
                        "source_relative_path": str(info.get("relative_path", "")),
                        "stack_line_number": int(info.get("line_number", 0)),
                        "stack_symbol": str(info.get("symbol", "")),
                        "stack_assert_expr": assert_expr,
                        "matched_start_line": start_line,
                        "matched_end_line": end_line,
                        "matched_line_number": start_line,
                        "context_start_line": context_start,
                        "context_end_line": context_end,
                        "matched_snippet": snippet,
                        "context_excerpt": CrashStore._format_context_excerpt(lines, context_start, context_end),
                    }

        return best_match

    @staticmethod
    def _camel_to_snake(value: str) -> str:
        value = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", value)
        value = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", value)
        return value.replace("-", "_").lower()

    def save(
        self,
        sdf_path: Path,
        reason: str,
        logs: str,
        manifest: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        raw_target = self.record_raw(sdf_path, reason, logs, manifest)
        promoted = self.promote_raw_artifact(raw_target)
        if promoted is not None:
            LOGGER.critical("Unique crash stored in %s", promoted)
        return {
            "raw_target": raw_target,
            "unique_target": promoted,
            "duplicate": promoted is None,
        }

    def record_raw(
        self,
        sdf_path: Path,
        reason: str,
        logs: str,
        manifest: dict[str, Any] | None = None,
    ) -> Path:
        cleaned_logs = logs
        signature = self._signature(logs)
        raw_target = self._next_dir(self.raw_dir, "crash")
        self._write_artifact(raw_target, sdf_path, cleaned_logs, reason, signature, manifest)
        return raw_target

    def promote_raw_artifact(self, raw_target: Path) -> Path | None:
        metadata_path = raw_target / "metadata.json"
        sdf_path = raw_target / "crash.sdf"
        log_path = raw_target / "error.log"
        if not metadata_path.exists() or not sdf_path.exists() or not log_path.exists():
            return None

        try:
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

        signature = str(metadata.get("signature", "")).strip()
        if not signature:
            try:
                logs = log_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return None
            signature = self._signature(logs)
            metadata["signature"] = signature

        if signature in self.seen_signatures:
            return None

        self.seen_signatures.add(signature)
        unique_target = self._next_dir(self.unique_dir, "unique_crash")
        shutil.copy2(sdf_path, unique_target / "crash.sdf")
        shutil.copy2(log_path, unique_target / "error.log")
        if (raw_target / "replay").is_dir():
            shutil.copytree(raw_target / "replay", unique_target / "replay")
        (unique_target / "metadata.json").write_text(
            json.dumps(metadata, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return unique_target

    def sync_unique_from_raw(self) -> dict[str, int]:
        raw_artifacts = sorted(
            path
            for path in self.raw_dir.iterdir()
            if path.is_dir() and (path / "crash.sdf").exists() and (path / "error.log").exists()
        )
        promoted = 0
        duplicates = 0
        for raw_target in raw_artifacts:
            unique_target = self.promote_raw_artifact(raw_target)
            if unique_target is None:
                duplicates += 1
            else:
                promoted += 1
        return {
            "raw_count": len(raw_artifacts),
            "unique_count": self._count_artifact_dirs(self.unique_dir),
            "promoted": promoted,
            "duplicates": duplicates,
        }

    @staticmethod
    def _move_dir(source: Path, target: Path) -> Path:
        candidate = target
        if candidate.exists():
            digest = hashlib.sha1(str(source).encode("utf-8")).hexdigest()[:8]
            candidate = target.with_name(f"{target.name}_{digest}")
        shutil.move(str(source), str(candidate))
        return candidate

    @staticmethod
    def _annotate_crash_metadata(
        target_dir: Path,
        logs: str,
        classification: str,
        match_result: dict[str, Any],
    ) -> None:
        metadata_path = target_dir / "metadata.json"
        try:
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            metadata = {}

        first_line = logs.splitlines()[0].strip() if logs else ""
        metadata["crash_bucket"] = classification
        metadata["stack_first_line"] = first_line
        metadata["dart_source_path"] = str(match_result.get("source_path", ""))
        metadata["source_contains_assert"] = match_result.get("match_kind") == "assert"
        metadata["dart_context_match_kind"] = match_result.get("match_kind")
        metadata["dart_context_match"] = {
            "source_relative_path": match_result.get("source_relative_path"),
            "stack_line_number": match_result.get("stack_line_number"),
            "stack_symbol": match_result.get("stack_symbol"),
            "stack_assert_expr": match_result.get("stack_assert_expr"),
            "matched_line_number": match_result.get("matched_line_number"),
            "matched_start_line": match_result.get("matched_start_line"),
            "matched_end_line": match_result.get("matched_end_line"),
            "context_start_line": match_result.get("context_start_line"),
            "context_end_line": match_result.get("context_end_line"),
            "matched_snippet": match_result.get("matched_snippet"),
            "context_excerpt": match_result.get("context_excerpt"),
        }
        metadata_path.write_text(
            json.dumps(metadata, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    @staticmethod
    def _signature(logs: str) -> str:
        # Equation 2: oracle/error family + bounded normalized frames + sanitizer.
        sanitizer = re.search(r"(?:ERROR|SUMMARY): (AddressSanitizer|LeakSanitizer|UndefinedBehaviorSanitizer): ([^\n]+)", logs)
        error = sanitizer.group(1) if sanitizer else ('assertion' if re.search(r'Assertion.*failed', logs) else 'abnormal_exit')
        process_code = re.search(r'SMIGFUZZ_PROCESS_RETURN_CODE=(-?\d+)', logs)
        if error == 'abnormal_exit' and process_code:
            code = int(process_code.group(1))
            signal_code = -code if code < 0 else code - 128
            error = {4: 'illegal_instruction', 6: 'abort', 7: 'bus_error', 8: 'floating_point_exception', 11: 'segmentation_fault'}.get(signal_code, error)
        if re.search(r'Segmentation fault|SMIGFUZZ_PROCESS_RETURN_CODE=-?11\b|SMIGFUZZ_PROCESS_RETURN_CODE=139\b', logs):
            error = 'segmentation_fault'
        _, assertion, stack = normalize_stack_text(logs)
        frames = [line.strip() for line in logs.splitlines() if re.match(r'\s*#\d+\s', line)][:8]
        if frames:
            stack = '\n'.join(frames)
        normalized = HEX_ADDR_RE.sub('0xADDR', stack or assertion)
        normalized = NUMBER_RE.sub('N', normalized)
        detail = HEX_ADDR_RE.sub('0xADDR', sanitizer.group(2)) if sanitizer else assertion
        detail = NUMBER_RE.sub('N', detail)
        if not normalized and not detail:
            tail = [line for line in logs.splitlines() if not line.startswith('SMIGFUZZ_ACTION') and not line.startswith('SMIGFUZZ_WARMUP')]
            normalized = NUMBER_RE.sub('N', HEX_ADDR_RE.sub('0xADDR', '\n'.join(tail[-12:])))
        return json.dumps([error, normalized, detail], separators=(',', ':'))

    @staticmethod
    def _next_dir(root: Path, prefix: str) -> Path:
        index = 0
        while True:
            candidate = root / f"{prefix}_{index}"
            if not candidate.exists():
                candidate.mkdir(parents=True, exist_ok=False)
                return candidate
            index += 1

    @staticmethod
    def _write_artifact(
        target_dir: Path,
        sdf_path: Path,
        logs: str,
        reason: str,
        signature: str,
        manifest: dict[str, Any] | None,
    ) -> None:
        shutil.copy2(sdf_path, target_dir / "crash.sdf")
        execution = (manifest or {}).get("execution") or {}
        evidence = Path(execution.get("folder", ""))
        if execution.get("folder") and evidence.is_dir():
            shutil.copytree(evidence, target_dir / "replay")

        (target_dir / "error.log").write_text(logs + "\n", encoding="utf-8")
        metadata = {
            "reason": reason,
            "signature": signature,
            "saved_at": int(time.time()),
            "manifest": manifest or {},
        }
        (target_dir / "metadata.json").write_text(
            json.dumps(metadata, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
