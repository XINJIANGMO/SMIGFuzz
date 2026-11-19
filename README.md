# SMIGFuzz

**Structure-Preserving Semantic Mutation and Interaction-Guided Fuzzing for Gazebo**

Main-experiment code for the accompanying manuscript. The layout follows
[GzFuzz](https://github.com/liyitao-code/GzFuzz): source code in `src/`, data in
`data/`, and target versions in `gazebo_version.txt`. Here `data/` contains only
main-experiment inputs; historical results and comparison methods are omitted.

## Structure

```text
src/
  main.py              Main experiment entry point
  run.sh               GPT-4o / 12-hour / hybrid-retrieval launcher
  smigfuzz/            Python implementation
  harness/             Jetty TestFixture driver and CMake definition
data/
  seeds/               468 SDF seed scenes and provenance notes
  formulas.json        Cached semantic constraints
gazebo_version.txt     Jetty component versions and pinning limitations
pyproject.toml         Python dependency and editable-install configuration
```

## Environment

The manuscript uses Ubuntu Noble and source-built Gazebo Jetty. Required tools:
Python 3.10+, Ruby/ERB, CMake 3.22.1+, a C++17 compiler, Jetty development libraries,
and lcov. Component versions are listed in [gazebo_version.txt](gazebo_version.txt).
The OpenAI-compatible Python SDK is installed by the `llm` extra below.

Start with an existing source-built Jetty workspace. Its build must be instrumented
for gcov/lcov (`*.gcno` files must exist). If it is not instrumented, rebuild it in
the Gazebo workspace using the compiler settings for your experiment, for example:

```bash
# Run in the Gazebo workspace, not in the SMIGFuzz repository:
colcon build --merge-install --cmake-args \
  -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=ON \
  '-DCMAKE_C_FLAGS=--coverage -O0 -g' \
  '-DCMAKE_CXX_FLAGS=--coverage -O0 -g' \
  -DCMAKE_EXE_LINKER_FLAGS=--coverage \
  -DCMAKE_SHARED_LINKER_FLAGS=--coverage
```

Then, from the SMIGFuzz repository root:

```bash
export SMIGFUZZ_WORKSPACE_ROOT=/path/to/gz_jetty  # replace with the real path
source "$SMIGFUZZ_WORKSPACE_ROOT/install/setup.bash"
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[llm]"

# Local rendering check: no LLM or simulator execution.
./src/run.sh --once --prepare-only --no-llm --seed data/seeds/world_joint.sdf
# Check tools, coverage notes, C++ compilation, and a counted native warm-up.
./src/run.sh --check --no-llm

# Set OPENAI_API_KEY through your shell, or use the ignored root api_key file.
./src/run.sh
```

The native check writes evidence under `artifacts/environment_check/` and exits.
It does not start a 12-hour campaign or contact the LLM provider. The full run
requires the SDK and an API key; missing dependencies are reported before startup
instead of silently changing the experiment to heuristic-only execution. The check
does not authenticate the API key or replace lifecycle testing on the target build.
Rendering checks may update the constraint cache; retain the intended cache state
when preparing independent controlled runs.

## Main experiment

```bash
./src/run.sh --help
./src/run.sh --time 3600
# Prepare one template locally without LLM calls or simulator execution:
./src/run.sh --once --prepare-only --no-llm --seed data/seeds/world_joint.sdf
# Equivalent direct entry point with the main example settings:
python src/main.py --time 43200 --enable-component-rag --component-rag-mode hybrid
```

The primary comparison in the manuscript uses GPT-4o and five independent 12-hour
runs. The launcher starts one run. The current parameter defaults are runnable
examples; original per-run manifests and exact target commits have not been
recovered. Use separate initial artifact/corpus/coverage state for independent runs.

Override `SMIGFUZZ_MODEL`, `SMIGFUZZ_BASE_URL`, `SMIGFUZZ_SOURCE_ROOT` or
`SMIGFUZZ_BUILD_DIR` as needed. The launcher defaults to GPT-4o and the OpenAI endpoint; the direct Python
entry point also accepts the legacy OPENAI_* / DEEPSEEK_* backend variables. Source/build paths default to `$SMIGFUZZ_WORKSPACE_ROOT/{src,build}`.
Use an editable checkout: inputs and C++ sources are resolved relative to its root.

## Paper-to-code mapping

| Main mechanism | Implementation under `src/` |
| --- | --- |
| Constraint preparation and reusable semantic templates | `smigfuzz/knowledge.py`, `smigfuzz/template.py` |
| Source/test evidence retrieval during preparation | `smigfuzz/component_rag.py`, `smigfuzz/official_tests.py` |
| Interaction topology and lifecycle candidates | `smigfuzz/topology.py`, `smigfuzz/lifecycle.py` |
| Counted warm-up, ordered actions and observation | `harness/main.cc` |
| Scheduling, coverage and deduplicated failures | `smigfuzz/fuzzer.py`, `smigfuzz/runtime.py` |

### Dynamic harnesses and the checked-in driver

In the manuscript, a lifecycle harness is constructed for a selected interaction
candidate: its scene, dependency motif, target, ordered actions, backend and
observation settings determine the executable test. One instantiated scene can
produce several candidates and therefore several harness executions. A retained
per-candidate harness represents that particular test, rather than the full space
of interactions the method may construct.

**`src/harness/main.cc` in this checkout is a reusable reference driver template,
not a C++ file emitted by one fuzzing-loop iteration.** The current implementation
dynamically binds a scene and candidate parameters to its finite action modes.
It does not synthesize arbitrary new C++ actions or unrestricted operation sequences.

For each execution, `src/smigfuzz/lifecycle.py` saves a directory under
`artifacts/lifecycle/` containing `scene.sdf`, a copy of the driver and CMake file,
`execution.json` (candidate bindings, command, outcome and logs), and `replay.sh`.
These files together describe a concrete, scene-specific test instance. The copied
`main.cc` alone does not identify the instance: its scene and execution parameters
are also required. Such an archived instance may illustrate one selected
interaction, but the checked-in driver must not be labeled as a proven output
from a particular experiment iteration.

Runtime output remains in ignored root `artifacts/`: generated inputs, coverage,
session reports, interaction ledgers, crash clusters and replay files. It is not
part of the distributed input data. Installation, CLI loading and local ERB
rendering have been checked. Native Jetty compilation and execution must still
pass `--check` on the experiment host before starting a full campaign.

See [data/seeds/README.md](data/seeds/README.md) for input provenance limitations.
Citation metadata is in [CITATION.cff](CITATION.cff). All rights reserved; no public
reuse license has been granted. See [LICENSE](LICENSE).

## Reported issues

The following 60 reports reproduce **Table 3 of the accompanying manuscript**.
They cover the full development and evaluation campaign, including 46 crash-class
and 14 non-crash reports; they are not the yield of one controlled 12-hour run.
Statuses are the manuscript's documented review snapshot, not live GitHub states:
46 Fixed (23 marked with an author-submitted merged repair PR), five Confirmed,
and nine Open. `Fixed*` marks those 23 author-linked repairs. Confirmed labels link
to the supporting evidence retained in the PDF.

| No. | Issue | Opened | Status in paper | Report title |
| --- | --- | --- | --- | --- |
| 1 | [gz-gui#661](https://github.com/gazebosim/gz-gui/issues/661) | 2025-03-13 | Fixed\* | UNIT_MainWindow_TEST fails: can’t get the expected value |
| 2 | [gz-sensors#510](https://github.com/gazebosim/gz-sensors/issues/510) | 2025-03-25 | Fixed\* | INTEGRATION_depth_camera fails when running continuously multiple times |
| 3 | [gz-sim#2902](https://github.com/gazebosim/gz-sim/issues/2902) | 2025-05-15 | Open | Crashed after giving an illegal parameter when calling /world/default/control service |
| 4 | [gz-sim#2903](https://github.com/gazebosim/gz-sim/issues/2903) | 2025-05-15 | Fixed | Crashed when adding LiftDrag plugin without designating a specific entity |
| 5 | [gz-sim#2904](https://github.com/gazebosim/gz-sim/issues/2904) | 2025-05-15 | Open | Crashed when calling /world/default/generate_world_sdf using illegal parameters |
| 6 | [gz-sim#2920](https://github.com/gazebosim/gz-sim/issues/2920) | 2025-05-23 | Fixed | Crashed when adding AdvancedLiftDrag plugin without designating a specific entity |
| 7 | [gz-sim#2922](https://github.com/gazebosim/gz-sim/issues/2922) | 2025-05-26 | [Confirmed](https://github.com/space-ros/demos/pull/104#pullrequestreview-3354626629) | Ogre2 Crash: Fragment Shader Compilation Failure Due to getShadowPoint Parameter Mismatch |
| 8 | [gz-sim#2934](https://github.com/gazebosim/gz-sim/issues/2934) | 2025-06-04 | Fixed | Always service call timeout when calling /marker service |
| 9 | [gz-sim#2937](https://github.com/gazebosim/gz-sim/issues/2937) | 2025-06-05 | Open | Failed to setPose in GUI |
| 10 | [gz-sim#2954](https://github.com/gazebosim/gz-sim/issues/2954) | 2025-06-17 | Fixed\* | Crash when clicking entity tree in GUI after loading invalid render engine |
| 11 | [gz-gui#687](https://github.com/gazebosim/gz-gui/issues/687) | 2025-06-19 | Fixed\* | Critical: Null pointer dereference crashes in gz-gui plugins during initialization |
| 12 | [gz-msgs#522](https://github.com/gazebosim/gz-msgs/issues/522) | 2025-07-01 | Open | gz msg -i short-option argument parsing does not support a separated value |
| 13 | [gz-transport#661](https://github.com/gazebosim/gz-transport/issues/661) | 2025-07-02 | Fixed\* | Crash when using gz param with invalid registry namespace |
| 14 | [gz-sim#2981](https://github.com/gazebosim/gz-sim/issues/2981) | 2025-07-17 | Fixed\* | Crash on set_pose when an included model has no link element |
| 15 | [gz-sim#2983](https://github.com/gazebosim/gz-sim/issues/2983) | 2025-07-18 | Fixed\* | Crash when closing Apply force and torque after the world starts simulation |
| 16 | [gz-sim#3011](https://github.com/gazebosim/gz-sim/issues/3011) | 2025-08-04 | Fixed | Null Pointer Dereference in KeyPublisher::eventFilter with Null QEvent Argument |
| 17 | [gz-sim#3048](https://github.com/gazebosim/gz-sim/issues/3048) | 2025-09-02 | Fixed\* | Crash when clicking ADD CASCADE after gz sim with default Ogre2 |
| 18 | [gz-sim#3050](https://github.com/gazebosim/gz-sim/issues/3050) | 2025-09-02 | Fixed\* | Null Pointer Dereference in OnRefreshCamerasImpl causing segmentation fault |
| 19 | [gz-sim#3058](https://github.com/gazebosim/gz-sim/issues/3058) | 2025-09-04 | Fixed\* | Crash when switching Debug Visualization Mode while GI is disabled |
| 20 | [gz-sim#3060](https://github.com/gazebosim/gz-sim/issues/3060) | 2025-09-04 | Fixed\* | Crash when disabling GI with active debug visualization mode |
| 21 | [gz-sim#3069](https://github.com/gazebosim/gz-sim/issues/3069) | 2025-09-05 | Open | Crash after using quick start to select and run an SDF |
| 22 | [gz-sim#3077](https://github.com/gazebosim/gz-sim/issues/3077) | 2025-09-07 | Fixed\* | Crash when selecting a static model without links using ApplyForceTorque |
| 23 | [gz-sim#3079](https://github.com/gazebosim/gz-sim/issues/3079) | 2025-09-08 | Fixed\* | Crash when using gz param because parameters have no validity check |
| 24 | [gz-sim#3080](https://github.com/gazebosim/gz-sim/issues/3080) | 2025-09-09 | Fixed\* | Crash when removing a model with nested includes via service call |
| 25 | [gz-sim#3083](https://github.com/gazebosim/gz-sim/issues/3083) | 2025-09-10 | Fixed\* | Crash when setting Anisotropic after Global Illumination is disabled |
| 26 | [gz-sim#3109](https://github.com/gazebosim/gz-sim/issues/3109) | 2025-10-14 | Fixed | Save World and Save world as do not work after Qt6 migration |
| 27 | [gz-sim#3117](https://github.com/gazebosim/gz-sim/issues/3117) | 2025-10-16 | Fixed\* | Help button in Joint Position Controller does not show help text |
| 28 | [gz-sim#3131](https://github.com/gazebosim/gz-sim/issues/3131) | 2025-10-17 | Fixed\* | Crash when adding a light to a model in Component Inspector Editor |
| 29 | [gz-sim#3132](https://github.com/gazebosim/gz-sim/issues/3132) | 2025-10-17 | Fixed\* | Crash when using gz sim with an invalid SDF-file and playback-flag combination |
| 30 | [gz-sim#3154](https://github.com/gazebosim/gz-sim/issues/3154) | 2025-10-24 | Open | Using Add in Component Inspector Editor during simulation freezes the GUI |
| 31 | [gz-sim#3217](https://github.com/gazebosim/gz-sim/issues/3217) | 2025-12-12 | Open | INTEGRATION_reset_sensors crashed when running alone |
| 32 | [gz-common#731](https://github.com/gazebosim/gz-common/issues/731) | 2025-12-14 | [Confirmed](https://github.com/gazebosim/gz-common/issues/731#issuecomment-3656672540) | Segmentation fault in Image class due to missing deep-copy semantics |
| 33 | [gz-sim#3230](https://github.com/gazebosim/gz-sim/issues/3230) | 2025-12-19 | Fixed\* | ODE assertion failure when convex decomposition generates zero meshes |
| 34 | [gz-sim#3239](https://github.com/gazebosim/gz-sim/issues/3239) | 2025-12-24 | Fixed\* | UtilTest.LoadMesh failed in Coverage environment due to timeout |
| 35 | [gz-sim#3241](https://github.com/gazebosim/gz-sim/issues/3241) | 2025-12-24 | Fixed | Deadlock in gz::sim::Barrier when initialized with zero thread count |
| 36 | [gz-sim#3243](https://github.com/gazebosim/gz-sim/issues/3243) | 2025-12-27 | Fixed\* | Crash when dynamically removing models with mimic constraints |
| 37 | [gz-sim#3246](https://github.com/gazebosim/gz-sim/issues/3246) | 2025-12-29 | [Confirmed](https://github.com/gazebosim/gz-sim/issues/3246#issuecomment-3696394295) | Crash due to non-positive definite inertia matrices in fluid_added_mass |
| 38 | [gz-common#740](https://github.com/gazebosim/gz-common/issues/740) | 2026-01-06 | Fixed\* | Animation::Time returns NaN when animation length is zero and looping is enabled |
| 39 | [gz-common#741](https://github.com/gazebosim/gz-common/issues/741) | 2026-01-06 | Fixed | Infinite loop in SkeletonAnimation::PoseAtX when X-axis displacement is zero |
| 40 | [gz-sim#3266](https://github.com/gazebosim/gz-sim/issues/3266) | 2026-01-14 | Fixed | Negative joint damping causes assertion failure in DART plugin |
| 41 | [gz-physics#841](https://github.com/gazebosim/gz-physics/issues/841) | 2026-01-16 | Fixed | Crash in dSolveLCP triggered by unvalidated NaN friction coefficients in SDF |
| 42 | [gz-sensors#584](https://github.com/gazebosim/gz-sensors/issues/584) | 2026-01-17 | [Confirmed](https://github.com/gazebosim/gz-sensors/issues/584#issuecomment-5324600565) | Crash in Ogre::AxisAlignedBox triggered by invalid camera clip planes |
| 43 | [gz-physics#843](https://github.com/gazebosim/gz-physics/issues/843) | 2026-01-17 | Fixed | Crash when setting radius to NaN |
| 44 | [gz-physics#844](https://github.com/gazebosim/gz-physics/issues/844) | 2026-01-17 | Fixed | Crash in BodyNode::updateBiasForce caused by unvalidated NaN parameters |
| 45 | [gz-physics#845](https://github.com/gazebosim/gz-physics/issues/845) | 2026-01-19 | Fixed | Crash when setting acceleration to Inf in DiffDrive plugin |
| 46 | [gz-physics#846](https://github.com/gazebosim/gz-physics/issues/846) | 2026-01-19 | Fixed | Crash when setting joint lower limit greater than upper limit |
| 47 | [gz-sensors#586](https://github.com/gazebosim/gz-sensors/issues/586) | 2026-01-19 | Open | Ogre2 crash due to float overflow when visual geometry size is near DBL_MAX |
| 48 | [gz-physics#847](https://github.com/gazebosim/gz-physics/issues/847) | 2026-01-20 | Fixed | Crash when Heightmap size or position is set to DBL_MAX |
| 49 | [gz-physics#848](https://github.com/gazebosim/gz-physics/issues/848) | 2026-01-20 | Fixed | Crash in DART BoxedLcpConstraintSolver caused by zero-mass body with contacts |
| 50 | [gz-physics#849](https://github.com/gazebosim/gz-physics/issues/849) | 2026-01-20 | Fixed | Crash in DART addChildArtInertiaToDynamic due to zero-mass leaf link |
| 51 | [gz-physics#850](https://github.com/gazebosim/gz-physics/issues/850) | 2026-01-20 | Fixed | Crash in DART addChildBiasForceToDynamic caused by spring stiffness overflow |
| 52 | [gz-physics#851](https://github.com/gazebosim/gz-physics/issues/851) | 2026-01-20 | Fixed | Crash in DART updateInvProjArtInertiaDynamic due to epsilon mass in Ball Joint |
| 53 | [gz-physics#854](https://github.com/gazebosim/gz-physics/issues/854) | 2026-01-22 | Fixed | Crash in DART updateAccelerationDynamic when simulating a dynamic link with zero mass or inertia |
| 54 | [gz-physics#856](https://github.com/gazebosim/gz-physics/issues/856) | 2026-01-23 | Fixed | Crash in DART updateTransmittedForceFD due to numerical overflow |
| 55 | [gz-physics#861](https://github.com/gazebosim/gz-physics/issues/861) | 2026-01-28 | Fixed | Crash in DART setTransformFromParentBodyNode due to overflow in cumulative transform matrices |
| 56 | [gz-physics#862](https://github.com/gazebosim/gz-physics/issues/862) | 2026-01-28 | Fixed | Crash in DART updateArtInertia due to numerical overflow in spatial inertia |
| 57 | [gz-sim#3318](https://github.com/gazebosim/gz-sim/issues/3318) | 2026-02-07 | [Confirmed](https://github.com/gazebosim/gz-sim/pull/3345) | Model deleted when adding Link via Component Inspector during runtime |
| 58 | [gz-physics#864](https://github.com/gazebosim/gz-physics/issues/864) | 2026-02-11 | Fixed\* | Bullet Featherstone crash when loading a model with a ball joint |
| 59 | [gz-sim#3530](https://github.com/gazebosim/gz-sim/issues/3530) | 2026-05-08 | Open | Crash when loading a hydrodynamics system scene |
| 60 | [gz-physics#1010](https://github.com/gazebosim/gz-physics/issues/1010) | 2026-06-21 | Fixed | Crash in DART ContactConstraint due to infinite sphere radius (assertion failure) |
