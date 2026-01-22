import os
import sys
import argparse
import subprocess
import random
import time
import shutil
import glob
import logging
import re
from typing import Tuple
from openai import OpenAI

# ================= Configuration =================

# API Configuration
API_KEY = os.getenv("OPENAI_API_KEY") or "sk-QwVl0tajCESHZMmfk0YdG8WTu80QMUBPmEiIN1CAS1ebOEcQ" 
BASE_URL = "https://xiaoai.plus/v1"
MODEL_NAME = "gpt-4o"

# Directories
SEEDS_DIR = "seeds"          
GENERATED_DIR = "generated"  
CRASHES_DIR = "crashes_raw"      # Stores ALL crashes
UNIQUE_CRASHES_DIR = "crashes_unique" # Stores DE-DUPED crashes
CORPUS_DIR = "corpus"        
COVERAGE_DIR = "coverage"    

# Files
COV_LOG_FILE = "cov_line.txt"  # <--- 新增：覆盖率统计文件

# Execution Settings
GZ_SIM_CMD = f"gz sim"
GZ_CHECK_CMD = f"gz sdf -k"      
LCOV_CMD = "lcov"

# Two-stage simulation strategy
SIM_ITERATIONS_FAST = "100"   # Fast check for immediate crashes
SIM_ITERATIONS_FULL = "2000"  # Full run for coverage/stability
TIMEOUT_SEC = 300         
MAX_RETRIES = 3          

# Regex for Crash Deduplication
ASSERTION_RE = re.compile(r"Assertion\s*`([^']+)'")
HEX_ADDR_RE = re.compile(r"0x[0-9a-fA-F]+")
NUMBER_RE = re.compile(r"\b[0-9]{2,}\b")

# Set up logging
logging.basicConfig(
    level=logging.DEBUG,  # 修改为 DEBUG
    format='%(asctime)s - [%(levelname)s] - %(message)s',
    handlers=[
        logging.FileHandler("fuzzer_log.txt"),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("GazeboFuzzer")

# ================= LLM Integration =================

class LLMInterface:
    def __init__(self, api_key=None, base_url=None, model="gpt-4o"):
        self.api_key = api_key or os.getenv("OPENAI_API_KEY")
        self.base_url = base_url or "https://xiaoai.plus/v1"
        self.model = model
        self.client = None
        
        if not self.api_key:
            logger.warning("Missing API key. Set OPENAI_API_KEY env var.")
        else:
            try:
                self.client = OpenAI(api_key=self.api_key, base_url=self.base_url)
                logger.info(f"OpenAI Client initialized via {self.base_url}")
            except Exception as e:
                logger.error(f"Failed to initialize OpenAI client: {e}")

    def generate_erb(self, seed_content, filename, error_feedback=None, mode="generate"):
        # Select Strategy to avoid local optima caused by overly specific prompts
        strategy_type = random.choice(["targeted", "creative"])
        logger.debug(f"Preparing API request for seed: {filename} (Mode: {mode}, Strategy: {strategy_type})")
        logger.debug(f"Seed content (truncated): {seed_content[:200]}...")

        if error_feedback:
            logger.debug(f"Error feedback provided: {error_feedback}")

        # === Strategy Definitions ===
        
        # 1. Targeted: Focus on constraint violations based on LLM's understanding
        strat_targeted = (
            "**STRATEGY: SEMANTIC CONSTRAINT VIOLATION**\n"
            "Your goal is to break the physics engine by feeding it mathematically impossible or numerically unstable definitions:\n"
            "1. **Analyze Constraints**: For each SDF tag you use (e.g., properties like mass, stiffness, limits), identify its implicit physical constraints.\n"
            "2. **Violate Constraints**: Intentionally generate values that contradict these constraints.\n"
            "3. **Boundary Edge Cases**: Inject values exactly at the edge of critical boundaries (0.0, -0.0, 1e-320, 1e308, NaN, Inf).\n"
            "4. **Logical Contradictions**: Set up conflicting states.\n"
            "Do not follow 'good practice'. Follow 'impossible practice'."
        )

        # 2. Creative: Open-ended, encourage weird combinations
        strat_creative = (
            "**STRATEGY: CHAOS & DISCOVERY**\n"
            "1. **Unusual Combinations**: Combine sensors/plugins that rarely go together.\n"
            "2. **Rare Tags**: Use valid SDF tags that are rarely used in standard models.\n"
            "3. **Randomness**: Mix valid physics with complete nonsense. Do NOT follow standard patterns.\n"
            "4. **No Limits**: Ignore 'realistic' constraints completely. If it parses, it's valid to try.\n"
        )

        selected_strat = ""
        if strategy_type == "targeted": selected_strat = strat_targeted
        else: selected_strat = strat_creative

        # Common Instructions: Emphasize Structural Validity
        common_instructions = (
            "**CRITICAL: SYNTAX INTEGRITY & LEGALITY**\n"
            "1. **Valid SDF Structure**: The output MUST be a syntactically correct SDF/XML document. Do not break open/close tags.\n"
            "2. **Preserve Skeleton**: Keep the root `<sdf>`, `<world>`, or `<model>` structure intact unless specifically mutating topology.\n"
            "3. **Lethal but Legal**: The 'poison' is in the parameter **values** (e.g. negative mass) and **relationships**, NOT in broken XML syntax.\n"
            "4. **Helpers**: Use `choose()`, `nasty_float()`, and `r()` to inject randomness.\n"
            "5. **Format**: Return ONLY raw ERB code. No markdown fences.\n"
        )

        task_instruction = ""
        if mode == "mutate":
             task_instruction = "Your task is to **MUTATE** the input ERB template based on the active strategy."
        else:
             task_instruction = "Your task is to **GENERATE** a new poisoned SDF based on the input seed."

        system_prompt = (
            "You are a Vulnerability Researcher targeting the Gazebo Physics Engine (gz-sim). \n"
            f"{task_instruction}\n\n"
            f"{selected_strat}\n\n"
            f"{common_instructions}"
        )

        user_content = f"Here is the source file '{filename}':\n\n{seed_content}"

        if error_feedback:
            user_content += f"\n\n[PREVIOUS ATTEMPT FAILED]\nError Log:\n{error_feedback}\nPlease FIX the ERB template."

        try:
            response = self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_content}
                ],
                temperature=0.9 if mode == "mutate" else 0.8, # Higher temp for mutation
                timeout=45 
            )
            logger.debug("API request successful.")
            content = response.choices[0].message.content.strip()
            
            # Clean markdown
            if content.startswith("```"): 
                content = content.split("\n", 1)[1]
                if content.endswith("```"): content = content.rsplit("\n", 1)[0]
            
            logger.debug(f"Generated ERB content (truncated): {content[:200]}...")  # 截断长内容
            return content.strip()
        except Exception as e:
            logger.error(f"LLM Call Failed: {e}")
            return seed_content

# ================= Core Logic =================

class Fuzzer:
    def __init__(self, duration=None):
        self.duration = duration
        self.llm = LLMInterface(api_key=API_KEY, base_url=BASE_URL, model=MODEL_NAME)
        self.setup_directories()
        
        # Initialize Coverage Log
        if not os.path.exists(COV_LOG_FILE):
            with open(COV_LOG_FILE, "w") as f:
                f.write("timestamp,covered_lines\n")
        
        self.max_coverage_lines = self.get_coverage_metrics() # Baseline
        logger.info(f"Initial Coverage Lines: {self.max_coverage_lines}")
        
        # Crash Deduplication Memory
        self.seen_crashes = set()

    def setup_directories(self):
        logger.debug("Setting up directories...")
        for d in [SEEDS_DIR, GENERATED_DIR, CRASHES_DIR, UNIQUE_CRASHES_DIR, CORPUS_DIR, COVERAGE_DIR]:
            logger.debug(f"Ensuring directory exists: {d}")
            os.makedirs(d, exist_ok=True)

    def inject_reproducibility(self, erb_content):
        logger.debug("Injecting reproducibility header into ERB content.")
        if "REPRODUCTION SEED" in erb_content:
            return erb_content
            
        header = (
            "<%\n"
            "  fuzz_seed = ENV['SEED'] ? ENV['SEED'].to_i : Time.now.to_i\n"
            "  srand(fuzz_seed)\n"
            "  # 基础随机\n"
            "  def r(min, max); rand() * (max - min) + min; end\n"
            "  def choose(*args); args.sample; end\n"
            "  # 新增：生成极端的浮点数 (NaN, Inf, 极小, 极大)\n"
            "  def nasty_float\n"
            "    [0.0, -1.0, -9999.9, 1.0e9, 1.0e-9, Float::NAN, Float::INFINITY].sample\n"
            "  end\n"
            "%>\n"
            "\n"
        )
        logger.debug("Reproducibility header injected.")
        return header + erb_content

    def render_erb_to_sdf(self, erb_content, output_path):
        logger.debug(f"Rendering ERB to SDF: {output_path}")
        erb_tmp = output_path + ".erb"
        with open(erb_tmp, "w") as f:
            f.write(erb_content)
        try:
            # Inject SEED env var for reproducibility
            env = os.environ.copy()
            env["SEED"] = str(int(time.time()))
            
            with open(output_path, "w") as f_out:
                subprocess.run(["erb", erb_tmp], stdout=f_out, stderr=subprocess.PIPE, check=True, text=True, env=env)
            logger.debug(f"Successfully rendered SDF: {output_path}")
            return True, None
        except subprocess.CalledProcessError as e:
            logger.error(f"Failed to render SDF: {e.stderr}")
            return False, e.stderr

    def validate_sdf(self, sdf_path):
        logger.debug(f"Validating SDF file: {sdf_path}")
        cmd = f"{GZ_CHECK_CMD} {sdf_path}"
        proc = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if proc.returncode != 0:
            logger.error(f"SDF validation failed: {proc.stderr}")
            return False, proc.stderr + "\n" + proc.stdout
        logger.debug(f"SDF validation passed: {sdf_path}")
        return True, None

    def run_simulation(self, sdf_path, iterations=SIM_ITERATIONS_FAST):
        logger.debug(f"Running simulation on SDF file: {sdf_path} (iters={iterations})")
        cmd = f"{GZ_SIM_CMD} -r -s --iterations {iterations} {sdf_path}"
        try:
            proc = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                stdout, stderr = proc.communicate(timeout=TIMEOUT_SEC)
            except subprocess.TimeoutExpired:
                proc.kill()
                stdout, stderr = proc.communicate()
            
            # Check for crash signals (segfault/abort) or specific error outputs
            if proc.returncode != 0:
                 logger.warning(f"Simulation failed w/ code {proc.returncode}")
            else:
                 logger.debug(f"Simulation completed successfully: {sdf_path}")
                 
            return proc.returncode, stdout, stderr
        except Exception as e:
            logger.error(f"Error running simulation: {e}")
            return -1, "", str(e)

    def get_coverage_metrics(self):
        logger.debug("Collecting coverage metrics...")
        """
        Runs lcov capture, parses the .info file to count covered lines,
        and appends the result to cov_line.txt.
        """
        info_file = os.path.join(COVERAGE_DIR, "lcov.info")
        build_dir = "/home/momo/w_s/build" # Check your build path!
        
        if not os.path.exists(build_dir):
            return 0

        # 1. Capture Coverage Info
        try:
            cmd = [LCOV_CMD, "--capture", "--directory", build_dir, "--output-file", info_file, 
                  "--ignore-errors", "mismatch,negative,empty,source"]
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception as e:
            logger.error(f"LCOV Capture failed: {e}")
            return 0

        # 2. Parse Covered Lines (DA:line,count where count > 0)
        total_covered_lines = 0
        if os.path.exists(info_file):
            try:
                # 获取 summary 输出
                cmd_summary = [LCOV_CMD, "--summary", info_file]
                result = subprocess.check_output(cmd_summary, stderr=subprocess.STDOUT, text=True)
                
                # lcov --summary 输出格式通常如下:
                # lines......: 15.3% (134 of 876 lines)
                # 我们需要提取括号里的第一个数字 "134"
                match = re.search(r"lines\.*:\s+[\d.]+\%\s+\((\d+)\s+of", result)
                if match:
                    total_covered_lines = int(match.group(1))
                    
            except subprocess.CalledProcessError as e:
                # 如果 info 文件为空或损坏，lcov --summary 可能会报错，这里做容错处理
                logger.warning(f"LCOV Summary failed (likely empty tracefile): {e.output.strip()}")
            except Exception as e:
                logger.error(f"Error parsing lcov summary: {e}")

        # 3. Append to Log File (only if changed or interval)
        if total_covered_lines > 0:
            try:
                with open(COV_LOG_FILE, "a") as f:
                    f.write(f"{int(time.time())},{total_covered_lines}\n")
            except Exception as e:
                logger.error(f"Failed to write to cov log: {e}")

        logger.debug(f"Total covered lines: {total_covered_lines}")
        return total_covered_lines

    def parse_crash_signature(self, logs) -> Tuple[bool, str, str]:
        """Extracted from filter_crash.py: Normalize stack trace and assertions."""
        # 是否有断言失败 & 断言表达式
        has_assert = "Assertion `" in logs
        assert_expr = ""
        m = ASSERTION_RE.search(logs)
        if m:
            assert_expr = m.group(1).strip()

        # 提取调用栈
        stack_start = logs.find("Stack trace (most recent call last):")
        normalized_stack = ""
        if stack_start != -1:
            stack_text = logs[stack_start:].splitlines()[1:]  # 跳过 "Stack trace..." 这一行
            norm_lines = []
            for line in stack_text:
                # 归一化地址和数字，避免地址/PID 差异导致认为是不同 crash
                l = HEX_ADDR_RE.sub("0xADDR", line)
                l = NUMBER_RE.sub("N", l)
                norm_lines.append(l.strip())
            normalized_stack = "\n".join(norm_lines).strip()
            
        return has_assert, assert_expr, normalized_stack

    def clean_log_output(self, logs: str) -> str:
        """
        Filters logs to keep only Assertion failures and Stack Traces.
        """
        lines = logs.splitlines()
        kept_lines = []
        
        stack_start_idx = -1
        for i, line in enumerate(lines):
            if "Stack trace (most recent call last):" in line:
                stack_start_idx = i
                break
            # Keep Assertion failures
            if "Assertion" in line and "failed" in line:
                kept_lines.append(line)
            # Keep Segmentation faults info if present in single lines before stack
            if "Segmentation fault" in line:
                kept_lines.append(line)
        
        # Always add the assertion failure if found, then the stack trace
        if stack_start_idx != -1:
            kept_lines.extend(lines[stack_start_idx:])
            
        return "\n".join(kept_lines)

    def save_crash(self, sdf_path, reason, logs):
        # 1. Clean Logs (Common for both)
        cleaned_logs = self.clean_log_output(logs)
        if not cleaned_logs.strip():
            cleaned_logs = f"No standard stack trace found.\nOriginal Tail:\n{logs[-1000:]}"
            
        # 2. Save to Raw (ALL Crashes)
        raw_idx = 0
        while True:
             candidate = os.path.join(CRASHES_DIR, f"crash_{raw_idx}")
             if not os.path.exists(candidate):
                 raw_save_dir = candidate
                 break
             raw_idx += 1
        
        os.makedirs(raw_save_dir, exist_ok=True)
        shutil.copy(sdf_path, os.path.join(raw_save_dir, "crash.sdf"))
        with open(os.path.join(raw_save_dir, "error.log"), "w") as f:
            f.write(f"Reason: {reason}\n\n{cleaned_logs}")
            
        logger.info(f"Crash saved to raw dir: {raw_save_dir}")

        # 3. Deduplication Check & Save to Unique
        has_assert, assert_expr, norm_stack = self.parse_crash_signature(logs)
        
        if norm_stack:
            crash_key = norm_stack
        elif has_assert:
            crash_key = assert_expr
        else:
            crash_key = logs[:500]

        if crash_key in self.seen_crashes:
            logger.info("  -> Duplicate. Not saving to unique dir.")
            return
        
        self.seen_crashes.add(crash_key)

        # Save Unique
        uniq_idx = 0
        while True:
             candidate = os.path.join(UNIQUE_CRASHES_DIR, f"unique_crash_{uniq_idx}")
             if not os.path.exists(candidate):
                 uniq_save_dir = candidate
                 break
             uniq_idx += 1
        
        os.makedirs(uniq_save_dir, exist_ok=True)
        shutil.copy(sdf_path, os.path.join(uniq_save_dir, "crash.sdf"))
        with open(os.path.join(uniq_save_dir, "error.log"), "w") as f:
            f.write(f"Reason: {reason}\n\n{cleaned_logs}")
            
        logger.critical(f"UNIQUE CRASH DETECTED! Saved to {uniq_save_dir}")

    def save_corpus(self, erb_content, original_name):
        timestamp = int(time.time())
        name = f"{original_name}_cov_{timestamp}.erb"
        path = os.path.join(CORPUS_DIR, name)
        with open(path, "w") as f:
            f.write(erb_content)
        logger.info(f"New Corpus Entry (Coverage Up): {name}")

    def fuzz_one_seed(self, seed_path, use_mutation=False):
        logger.info(f"Fuzzing seed: {seed_path} (Mutation: {use_mutation})")
        seed_name = os.path.basename(seed_path)
        with open(seed_path, "r") as f:
            content = f.read()

        # Strategy: If mutating corpus, use LLM to change logic. If new seed, just generate.
        mode = "mutate" if use_mutation else "generate"
        
        current_erb = None
        feedback = None

        for attempt in range(MAX_RETRIES + 1):
            if attempt == 0:
                current_erb = self.llm.generate_erb(content, seed_name, mode=mode)
            else:
                logger.warning(f"  Attempt {attempt}: Fixing SDF...")
                current_erb = self.llm.generate_erb(content, seed_name, error_feedback=feedback, mode=mode)

            current_erb = self.inject_reproducibility(current_erb)

            sdf_name = f"fuzz_{int(time.time())}.sdf"
            sdf_path = os.path.join(GENERATED_DIR, sdf_name)
            success, render_err = self.render_erb_to_sdf(current_erb, sdf_path)
            
            if not success:
                feedback = f"ERB render failed:\n{render_err}"
                continue 

            valid, validate_err = self.validate_sdf(sdf_path)
            if not valid:
                feedback = f"SDF validation failed:\n{validate_err}"
                continue 

            # Stage 1: Fast Run
            logger.info(f"Running Sim (Stage 1): {sdf_name}")
            ret_code, stdout, stderr = self.run_simulation(sdf_path, SIM_ITERATIONS_FAST)

            # Check for crashes
            if (ret_code != 0 and ret_code != 137 and ret_code != -9) or \
               "Segmentation fault" in stderr or "Assertion" in stderr:
                feedback = f"Simulation crashed with code {ret_code}.\nSTDERR:\n{stderr}"
                self.save_crash(sdf_path, f"Exit Code {ret_code}", stdout + "\n" + stderr)
                if os.path.exists(sdf_path): os.remove(sdf_path)
                return 

            # Stage 2: Coverage Check (and maybe longer run if promising)
            new_cov_lines = self.get_coverage_metrics()
            
            if new_cov_lines > self.max_coverage_lines:
                logger.info(f"Coverage Increase! {self.max_coverage_lines} -> {new_cov_lines}. Running full validation.")
                self.max_coverage_lines = new_cov_lines
                
                # Optional: Run longer to see if it crashes late?
                # For now, just save it to corpus immediately to lock in gains.
                self.save_corpus(current_erb, seed_name.replace(".sdf", ""))
            
            if os.path.exists(sdf_path):
                os.remove(sdf_path)
            break 

    def run(self):
        logger.info("Starting Fuzzer...")
        start_time = time.time()
        iteration = 0
        while True:
            logger.debug(f"Starting iteration {iteration}")
            if self.duration and (time.time() - start_time > self.duration):
                logger.info(f"Duration of {self.duration}s reached. Stopping fuzzer.")
                break

            seeds = glob.glob(os.path.join(SEEDS_DIR, "*.sdf"))
            corpus = glob.glob(os.path.join(CORPUS_DIR, "*.erb"))
            
            iteration += 1
            logger.info(f"--- Iteration {iteration} [Corpus Size: {len(corpus)}] ---")
            
            # Weighted choice: 40% Mutate Corpus, 60% New from Seeds
            if corpus and random.random() < 0.4:
                target = random.choice(corpus)
                logger.info(f"Target: Mutating Corpus {os.path.basename(target)}")
                
                # Instead of just re-rolling parameters, we now MUTATE the structure via LLM
                seed_path = target 
                self.fuzz_one_seed(seed_path, use_mutation=True)
                
            else:
                if not seeds:
                    logger.error("No seeds found!")
                    break
                target = random.choice(seeds)
                logger.info(f"Target: Fresh Seed {os.path.basename(target)}")
                self.fuzz_one_seed(target, use_mutation=False)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Gazebo Fuzzer")
    parser.add_argument("-t", "--time", type=int, help="Fuzzing duration in seconds", default=None)
    args = parser.parse_args()

    fuzzer = Fuzzer(duration=args.time)
    fuzzer.run()
