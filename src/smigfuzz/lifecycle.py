"""Topology-bound Jetty lifecycle candidates, harness execution, completion ledger."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import shlex
import subprocess
import time
import xml.etree.ElementTree as ET

from .runtime import classify_execution


def candidates(content: str, warmup: int = 120, observation: int = 20) -> list[dict]:
    root = ET.fromstring(content)
    result = []
    # Bind dependencies to owning scoped entities, never a same-named unrelated model.
    def visit(model, scope, backend):
        name = model.get('name', '')
        target = '::'.join([*scope, name])
        motifs = []
        if model.findall('./joint/axis/mimic') or model.findall('./joint/axis2/mimic'):
            motifs.append('mimic_dependency')
        if model.findall('./model') or model.findall('./include'):
            motifs.append('nested_ownership')
        if model.findall('./link/sensor'):
            motifs.append('sensor_ownership')
        for motif in motifs:
            for sequence in ('remove', 'reset_remove', 'service_remove'):
                result.append(dict(motif=motif, target=target, sequence=sequence, backend=backend, warmup=warmup, observation=observation))
        for plugin in model.findall('./plugin'):
            if 'DiffDrive' in plugin.get('name', ''):
                topic = plugin.findtext('topic')
                if topic:
                    result.append(dict(motif='controller_command_topic', target=topic, owner=target, sequence='publish_twist', message_type='gz.msgs.Twist', backend=backend, warmup=warmup, observation=observation))
        for child in model.findall('./model'):
            visit(child, [*scope, name], backend)
    for world in root.findall('./world'):
        backend = sorted((p.findtext('./engine/filename') or '') for p in world.findall('./plugin'))
        backend_id = json.dumps(backend)
        name = world.get('name', 'world')
        for model in world.findall('./model'):
            visit(model, [name], backend_id)
        result.append(dict(motif='world_lifecycle', target='', sequence='reset', backend=backend_id, warmup=warmup, observation=observation))
    for candidate in result:
        candidate['signature'] = hashlib.sha256(json.dumps(candidate, sort_keys=True).encode()).hexdigest()
    return result


class LifecycleRunner:
    def __init__(self, root: Path, artifacts: Path, timeout: int, source_root: Path | None = None):
        self.root, self.artifacts, self.timeout = root, artifacts, timeout
        self.binary = artifacts / 'harness-build' / 'smigfuzz_harness'
        self.ledger_file = artifacts / 'interaction_ledger.json'
        self.identity = {"gazebo_distribution": "Jetty", "driver_sha256": hashlib.sha256((root / 'src/harness/main.cc').read_bytes()).hexdigest(), "target_revisions": {}}
        if source_root:
            for repo in sorted(source_root.iterdir()) if source_root.is_dir() else []:
                if not (repo / '.git').exists():
                    continue
                try:
                    revision = subprocess.run(['git', '-C', str(repo), 'rev-parse', 'HEAD'], capture_output=True, text=True, timeout=2, check=True).stdout.strip()
                    dirty = subprocess.run(['git', '-C', str(repo), 'diff', '--quiet'], timeout=2).returncode != 0
                    self.identity['target_revisions'][repo.name] = dict(commit=revision, dirty=dirty)
                except (OSError, subprocess.SubprocessError):
                    self.identity['target_revisions'][repo.name] = dict(commit='unavailable')
        previous = json.loads(self.ledger_file.read_text()) if self.ledger_file.exists() else {}
        self.completed = set(previous.get('completed', [])) if isinstance(previous, dict) and previous.get('identity') == self.identity else set()

    def build(self, deadline=None):
        build_dir = self.binary.parent
        build_dir.mkdir(parents=True, exist_ok=True)
        for command in (["cmake", "-S", str(self.root / 'src/harness'), "-B", str(build_dir)], ["cmake", "--build", str(build_dir), "--parallel", "2"]):
            remaining = min(120, deadline - time.monotonic()) if deadline else 120
            if remaining <= 0: raise TimeoutError('campaign budget expired during harness build')
            proc = subprocess.run(command, capture_output=True, text=True, timeout=remaining)
            with (build_dir / 'build.log').open('a') as log:
                log.write(proc.stdout + proc.stderr)
            if proc.returncode: raise RuntimeError('Jetty harness build failed; inspect ' + str(build_dir / 'build.log'))

    def execute(self, scene: Path, candidate: dict, deadline=None) -> dict:
        signature = candidate.get('signature', 'initial')
        folder = self.artifacts / 'lifecycle' / (str(time.time_ns()) + '_' + signature[:12])
        folder.mkdir(parents=True)
        shutil.copy2(scene, folder / 'scene.sdf')
        shutil.copy2(self.root / 'src/harness/CMakeLists.txt', folder / 'CMakeLists.txt')
        # Archive the shared driver template; candidate/command below bind the instance.
        shutil.copy2(self.root / 'src/harness/main.cc', folder / 'main.cc')
        command = [str(self.binary.resolve()), str((folder / 'scene.sdf').resolve()), candidate['sequence'], candidate['target'], str(candidate['warmup']), str(candidate['observation'])]
        result = dict(candidate=candidate, command=command, observation_reached=False, folder=str(folder), target=self.identity, scene_sha256=hashlib.sha256(scene.read_bytes()).hexdigest())
        remaining = min(self.timeout, deadline - time.monotonic()) if deadline else self.timeout
        if remaining <= 0:
            result.update(outcome='budget_exhausted', return_code=None, stdout='', stderr='')
        else:
            try:
                proc = subprocess.Popen(command, env={**os.environ, "GZ_PARTITION": "smigfuzz_" + folder.name}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
                try:
                    stdout, stderr = proc.communicate(timeout=remaining)
                    code = proc.returncode
                except subprocess.TimeoutExpired:
                    try: os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError: pass
                    stdout, stderr = proc.communicate()
                    code = 124
                outcome = classify_execution(code, stdout, stderr)
                reached = outcome == 'completed' and 'SMIGFUZZ_OBSERVATION_REACHED' in stdout.splitlines()
                if outcome == 'completed' and not reached: outcome = 'incomplete'
                result.update(outcome=outcome, return_code=code, stdout=stdout, stderr=stderr, observation_reached=reached)
            except OSError as error:
                result.update(outcome='infrastructure_error', return_code=127, stdout='', stderr=str(error))
        result['actions'] = [line for line in result['stdout'].splitlines() if line.startswith('SMIGFUZZ_ACTION ')]
        replay_args = ["./build/smigfuzz_harness", "scene.sdf", candidate['sequence'], candidate['target'], str(candidate['warmup']), str(candidate['observation'])]
        (folder / 'replay.sh').write_text('#!/bin/sh\nset -eu\ncd "$(dirname "$0")"\ncmake -S . -B build\ncmake --build build\nexport GZ_PARTITION="smigfuzz_replay_$$"\nexec ' + shlex.join(replay_args) + '\n')
        (folder / 'replay.sh').chmod(0o755)
        (folder / 'execution.json').write_text(json.dumps(result, indent=2))
        if result['observation_reached'] and signature != 'initial':
            self.completed.add(signature)
            temp = self.ledger_file.with_suffix('.tmp')
            temp.write_text(json.dumps(dict(identity=self.identity, completed=sorted(self.completed)), indent=2))
            temp.replace(self.ledger_file)
        return result
