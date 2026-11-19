"""Startup checks and a native, asset-free Jetty warm-up check."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import re
import shutil
import subprocess
import sys


def validate_environment(paths, config) -> list[str]:
    errors = []
    if sys.version_info < (3, 10):
        errors.append('Python 3.10 or newer is required.')
    for executable in ['erb'] + ([] if config.prepare_only else ['cmake', 'c++', 'lcov']):
        if shutil.which(executable) is None:
            errors.append(f'Missing executable: {executable}')
    if not paths.seeds_dir.is_dir() or not next(paths.seeds_dir.glob('*.sdf'), None):
        errors.append(f'No SDF seeds found: {paths.seeds_dir}')
    if not paths.formulas_file.is_file():
        errors.append(f'Missing constraint cache: {paths.formulas_file}')
    if not config.prepare_only:
        if not config.source_root.is_dir():
            errors.append(f'Missing Gazebo source directory: {config.source_root}')
        if not config.build_dir.is_dir():
            errors.append(f'Missing Gazebo coverage build directory: {config.build_dir}')
        elif next(config.build_dir.rglob('*.gcno'), None) is None:
            errors.append(f'No gcno coverage notes in {config.build_dir}; rebuild Gazebo with coverage instrumentation.')
        if shutil.which('cmake'):
            proc = subprocess.run(['cmake', '--version'], capture_output=True, text=True, timeout=10)
            version = re.search(r'cmake version (\d+)\.(\d+)\.(\d+)', proc.stdout)
            if not version or tuple(map(int, version.groups())) < (3, 22, 1):
                errors.append('CMake 3.22.1 or newer is required.')
        if config.use_llm:
            if not config.api_key:
                errors.append('No API key. Set OPENAI_API_KEY (or SMIGFUZZ_API_KEY), or use --no-llm explicitly.')
            if importlib.util.find_spec('openai') is None:
                errors.append('Missing OpenAI-compatible SDK. Run: python -m pip install -e ".[llm]"')
    return errors


def native_check(paths, config) -> Path:
    from .lifecycle import LifecycleRunner
    folder = paths.artifacts_dir / 'environment_check'
    folder.mkdir(parents=True, exist_ok=True)
    scene = folder / 'world.sdf'
    scene.write_text('''<sdf version="1.10"><world name="smigfuzz_check">
<physics name="physics" type="ignored"><max_step_size>0.001</max_step_size></physics>
<plugin filename="gz-sim-physics-system" name="gz::sim::systems::Physics"/>
<model name="body"><link name="link"><inertial><mass>1</mass>
<inertia><ixx>1</ixx><iyy>1</iyy><izz>1</izz></inertia></inertial></link></model>
</world></sdf>''', encoding='utf-8')
    runner = LifecycleRunner(paths.base_dir, folder, config.timeout_sec, config.source_root)
    runner.build()
    result = runner.execute(scene, dict(sequence='initial', target='', warmup=20, observation=20))
    if not result['observation_reached']:
        raise RuntimeError(f"Native Jetty warm-up failed ({result['outcome']}); see {result['folder']}/execution.json")
    return Path(result['folder'])
