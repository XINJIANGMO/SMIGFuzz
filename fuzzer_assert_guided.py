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
from openai import OpenAI

# ================= Configuration =================

# API Configuration
API_KEY = os.getenv("OPENAI_API_KEY") or "sk-QwVl0tajCESHZMmfk0YdG8WTu80QMUBPmEiIN1CAS1ebOEcQ" 
BASE_URL = "https://xiaoai.plus/v1"
MODEL_NAME = "gpt-4o"

# Directories
SEEDS_DIR = "seeds"          
GENERATED_DIR = "generated"  
CRASHES_DIR = "crashes"      
CORPUS_DIR = "corpus"        
COVERAGE_DIR = "coverage"    
DART_SOURCE_DIR = "dart"     # Path to dart source code

# Files
COV_LOG_FILE = "cov_line.txt"

# Execution Settings
GZ_SIM_CMD = f"gz sim"
GZ_CHECK_CMD = f"gz sdf -k"      
LCOV_CMD = "lcov"

SIM_ITERATIONS = "2000"  
TIMEOUT_SEC = 300         
MAX_RETRIES = 3          

# Set up logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - [%(levelname)s] - %(message)s',
    handlers=[
        logging.FileHandler("fuzzer_guided_log.txt"),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("GazeboFuzzerGuided")

# ================= Assertion Scanner =================

class AssertionScanner:
    def __init__(self, root_dir, target_file=None):
        self.root_dir = root_dir
        self.target_file = target_file
        self.assertions = []
        self.scan()

    def scan(self):
        if self.target_file:
            logger.info(f"Scanning single file for assertions: {self.target_file}")
            search_files = [self.target_file]
            target_base = os.path.dirname(self.target_file) 
        else:
            logger.info(f"Scanning for assertions in {self.root_dir}...")
            search_files = None # use walk

        pattern = re.compile(r'(?:^|[\s\W])(assert|DART_ASSERT)\s*\((.*)')
        count = 0

        # Helper to process a single file path
        def process_file(file_path):
            nonlocal count
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    lines = f.readlines()
                    for i, line in enumerate(lines):
                        match = pattern.search(line)
                        if match:
                            code_snippet = line.strip()
                            if i + 1 < len(lines) and (code_snippet.count('(') > code_snippet.count(')')):
                                code_snippet += " " + lines[i+1].strip()

                            start_idx = max(0, i - 15)
                            end_idx = min(len(lines), i + 16)
                            context_block = "".join(lines[start_idx:end_idx])

                            self.assertions.append({
                                'file': file_path,
                                'line': i + 1,
                                'type': match.group(1),
                                'content': code_snippet,
                                'context_block': context_block
                            })
                            count += 1
            except Exception as e:
                logger.warning(f"Could not read {file_path}: {e}")

        if search_files:
            for f in search_files:
                process_file(f)
        else:
            for root, dirs, files in os.walk(self.root_dir):
                for file in files:
                    if file.endswith(('.cpp', '.hpp', '.c', '.h', '.cc')):
                        process_file(os.path.join(root, file))
                    path = os.path.join(root, file)
                    try:
                        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                            lines = f.readlines()
                            for i, line in enumerate(lines):
                                match = pattern.search(line)
                                if match:
                                    # Extract context (simplistic)
                                    code_snippet = line.strip()
                                    # Try to include next line if it looks incomplete
                                    if i + 1 < len(lines) and (code_snippet.count('(') > code_snippet.count(')')):
                                        code_snippet += " " + lines[i+1].strip()

                                    # Extract surrounding code block (e.g., +/- 15 lines)
                                    start_idx = max(0, i - 15)
                                    end_idx = min(len(lines), i + 16)
                                    context_block = "".join(lines[start_idx:end_idx])

                                    self.assertions.append({
                                        'file': path,
                                        'line': i + 1,
                                        'type': match.group(1),
                                        'content': code_snippet,
                                        'context_block': context_block
                                    })
                                    count += 1
                    except Exception as e:
                        logger.warning(f"Could not read {path}: {e}")
        
        logger.info(f"Found {count} assertions in codebase.")

    def get_random_assertion(self):
        if not self.assertions:
            return None
        return random.choice(self.assertions)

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

    def generate_guided_erb(self, assertion_target, error_feedback=None):
        logger.debug(f"Preparing API request for assertion: {assertion_target['file']}:{assertion_target['line']}")
        
        # Prepare context for the LLM
        target_info = (
            f"TARGET SOURCE FILE: {assertion_target['file']}\n"
            f"LINE NUMBER: {assertion_target['line']}\n"
            f"TARGET ASSERTION CODE: {assertion_target['content']}\n"
            f"SURROUNDING CODE CONTEXT:\n"
            f"```cpp\n{assertion_target['context_block']}\n```\n"
        )
        
        if error_feedback:
             logger.debug(f"Error feedback provided: {error_feedback}")

        system_prompt = (
            "You are a Vulnerability Researcher targeting the Gazebo Physics Engine and its underlying DART physics library. "
            "Your OBJECTIVE is to generate a 'poisoned' SDF/ERB file that specifically triggers the TARGET ASSERTION execution and causes it to FAIL (crash).\n\n"
            "Strategy:\n"
            "1. **Analyze the Assertion**: Look at the logic in the target assertion. What variables match the condition? Mass? Inertia? Joint Limits? Distance? NaN checks?\n"
            "2. **Reverse Engineer**: Deduce what kind of simulation scenario would reach this code path and violate the check.\n"
            "   - If it asserts `mass > 0`, generate a link with `mass = 0` or negative mass.\n"
            "   - If it asserts `!isnan(x)`, try to generate NaNs (e.g., divide by zero checks, huge forces).\n"
            "   - If it's in collision code, generate complex or degenerate collision shapes.\n"
            "   - If it's in joint dynamics, generate conflicting joint limits or extreme velocities.\n"
            "3. **Use Helpers**: Use `nasty_float` or specific values derived from your analysis.\n"
            "4. **Optimization**: Keep the SDF Minimal. Use fewer than 5 links. Avoid huge meshes or large arrays to save tokens and memory. Focus on PHYSICS parameters, not complex geometry.\n"
            "5. **Output**: Raw ERB content only (no markdown).\n"
        )

        user_content = (
            f"Please generate an ERB template to trigger this specific assertion failure:\n\n"
            f"{target_info}\n\n"
            f"Use the logic of the assertion to create an extremely edge-case scenario."
        )

        if error_feedback:
            user_content += f"\n\n[PREVIOUS ATTEMPT FAILED]\nError Log:\n{error_feedback}\nPlease FIX the ERB template to be valid SDF XML but still lethal."

        try:
            response = self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_content}
                ],
                temperature=0.9, # Slightly higher temperature for creativity in edge cases
                timeout=40
            )
            logger.debug("API request successful.")
            content = response.choices[0].message.content.strip()
            
            # Clean markdown
            if content.startswith("```"): 
                content = content.split("\n", 1)[1]
                if content.endswith("```"): content = content.rsplit("\n", 1)[0]
            
            return content.strip()
        except Exception as e:
            logger.error(f"LLM Call Failed: {e}")
            return "<model></model>" # Return empty valid-ish xml to fail gracefully downstream

    def mutate_seed_guided(self, seed_content, assertion_target, error_feedback=None):
        logger.debug(f"Preparing Seed Mutation API request for assertion: {assertion_target['file']}")

        target_info = (
            f"TARGET SOURCE FILE: {assertion_target['file']}\n"
            f"LINE NUMBER: {assertion_target['line']}\n"
            f"TARGET ASSERTION CODE: {assertion_target['content']}\n"
            f"SURROUNDING CODE CONTEXT:\n"
            f"```cpp\n{assertion_target['context_block']}\n```\n"
        )

        system_prompt = (
            "You are a Vulnerability Researcher targeting Gazebo/DART. "
            "Your OBJECTIVE is to MUTATE the provided valid SDF/ERB seed to specifically trigger the FAIL of the TARGET ASSERTION.\n\n"
            "Strategy:\n"
            "1. **Analyze the Seed**: Understand its current structure (links, joints, inertia).\n"
            "2. **Analyze the Assertion**: Determine what physical parameter violates the check (e.g., negative mass, degenerate inertia, extreme velocity).\n"
            "3. **Surgical Mutation**: Keep the valid XML structure of the seed, but aggressively modify specific numerical values or attributes to break the assertion.\n"
            "   - Example: If assertion checks `mass > 0`, change mass to `-1e-5` or `0`.\n"
            "   - Example: If assertion checks for NaNs, inject `1e308` or huge forces.\n"
            "4. **Optimization**: If the seed is large (>50 lines), Simplify it! Remove unnecessary visual/collision elements that aren't related to the assertion logic.\n"
            "5. **Output**: The FULL modified ERB content only."
        )

        # Truncate seed content if it's too huge to prevent token overflow
        if len(seed_content) > 10000:
            seed_content = seed_content[:10000] + "\n...[TRUNCATED]..."

        user_content = (
            f"Here is a valid Seed SDF/ERB:\n"
            f"```xml\n{seed_content}\n```\n\n"
            f"TARGET ASSERTION TO VIOLATE:\n"
            f"{target_info}\n\n"
            f"Please rewrite the seed, keeping its structure but poisoning the values to crash this assertion."
        )
        
        if error_feedback:
            user_content += f"\n\n[PREVIOUS ATTEMPT FAILED]\nError Log:\n{error_feedback}\nPlease FIX the ERB template to be valid SDF XML but still lethal."

        try:
            response = self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_content}
                ],
                temperature=0.8,
                timeout=40
            )
            content = response.choices[0].message.content.strip()
            if content.startswith("```"): 
                content = content.split("\n", 1)[1]
                if content.endswith("```"): content = content.rsplit("\n", 1)[0]
            return content.strip()
        except Exception as e:
            logger.error(f"LLM Mutation Call Failed: {e}")
            return seed_content

# ================= Core Logic =================

class Fuzzer:
    def __init__(self, duration=None, target_file=None):
        self.duration = duration
        self.llm = LLMInterface(api_key=API_KEY, base_url=BASE_URL, model=MODEL_NAME)
        self.scanner = AssertionScanner(DART_SOURCE_DIR, target_file=target_file)
        self.setup_directories()
        
        # Initialize Coverage Log
        if not os.path.exists(COV_LOG_FILE):
            with open(COV_LOG_FILE, "w") as f:
                f.write("timestamp,covered_lines\n")
        
        self.max_coverage_lines = self.get_coverage_metrics() # Baseline
        logger.info(f"Initial Coverage Lines: {self.max_coverage_lines}")

    def setup_directories(self):
        logger.debug("Setting up directories...")
        for d in [SEEDS_DIR, GENERATED_DIR, CRASHES_DIR, CORPUS_DIR, COVERAGE_DIR]:
            logger.debug(f"Ensuring directory exists: {d}")
            os.makedirs(d, exist_ok=True)

    def inject_reproducibility(self, erb_content):
        if "REPRODUCTION SEED" in erb_content:
            return erb_content
            
        header = (
            "<%\n"
            "  fuzz_seed = ENV['SEED'] ? ENV['SEED'].to_i : Time.now.to_i\n"
            "  srand(fuzz_seed)\n"
            "  # 基础随机\n"
            "  def r(min, max); rand() * (max - min) + min; end\n"
            "  def choose(*args); args.sample; end\n"
            "  # 极端浮点数 helper\n"
            "  def nasty_float\n"
            "    [0.0, -1.0, -9999.9, 1.0e9, 1.0e-9, Float::NAN, Float::INFINITY].sample\n"
            "  end\n"
            "%>\n"
            "<!-- Target Assertion Guided Generation -->\n"
            "\n"
        )
        return header + erb_content

    def render_erb_to_sdf(self, erb_content, output_path):
        erb_tmp = output_path + ".erb"
        with open(erb_tmp, "w") as f:
            f.write(erb_content)
        try:
            with open(output_path, "w") as f_out:
                subprocess.run(["erb", erb_tmp], stdout=f_out, stderr=subprocess.PIPE, check=True, text=True)
            return True, None
        except subprocess.CalledProcessError as e:
            logger.error(f"Failed to render SDF: {e.stderr}")
            return False, e.stderr

    def validate_sdf(self, sdf_path):
        cmd = f"{GZ_CHECK_CMD} {sdf_path}"
        proc = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if proc.returncode != 0:
            return False, proc.stderr + "\n" + proc.stdout
        return True, None

    def run_simulation(self, sdf_path):
        # Using -s (server only) and -r (run processing) and iterations to limit run time
        cmd = f"{GZ_SIM_CMD} -r -s --iterations {SIM_ITERATIONS} {sdf_path}"
        try:
            proc = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                stdout, stderr = proc.communicate(timeout=TIMEOUT_SEC)
            except subprocess.TimeoutExpired:
                proc.kill()
                stdout, stderr = proc.communicate()
            return proc.returncode, stdout, stderr
        except Exception as e:
            logger.error(f"Error running simulation: {e}")
            return -1, "", str(e)

    def get_coverage_metrics(self):
        info_file = os.path.join(COVERAGE_DIR, "lcov.info")
        build_dir = "/home/momo/w_s/build" 
        
        if not os.path.exists(build_dir):
            return 0

        try:
            cmd = [LCOV_CMD, "--capture", "--directory", build_dir, "--output-file", info_file, 
                  "--ignore-errors", "mismatch,negative,empty,source"]
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception as e:
            return 0

        total_covered_lines = 0
        if os.path.exists(info_file):
            try:
                cmd_summary = [LCOV_CMD, "--summary", info_file]
                result = subprocess.check_output(cmd_summary, stderr=subprocess.STDOUT, text=True)
                match = re.search(r"lines\.*:\s+[\d.]+\%\s+\((\d+)\s+of", result)
                if match:
                    total_covered_lines = int(match.group(1))
            except Exception:
                pass

        try:
            with open(COV_LOG_FILE, "a") as f:
                f.write(f"{int(time.time())},{total_covered_lines}\n")
        except Exception:
            pass

        return total_covered_lines

    def save_crash(self, sdf_path, reason, logs, assertion_info=None):
        idx = 0
        while True:
             candidate = os.path.join(CRASHES_DIR, f"crash_guided_{idx}")
             if not os.path.exists(candidate):
                 save_dir = candidate
                 break
             idx += 1
        
        os.makedirs(save_dir, exist_ok=True)
        shutil.copy(sdf_path, os.path.join(save_dir, "crash.sdf"))
        with open(os.path.join(save_dir, "error.log"), "w") as f:
            f.write(f"Reason: {reason}\n")
            if assertion_info:
                f.write(f"\nTargeted Assertion:\nFile: {assertion_info['file']}\nLine: {assertion_info['line']}\nCode: {assertion_info['content']}\n")
            f.write(f"\nLogs:\n{logs}")
        logger.critical(f"CRASH DETECTED! Saved to {save_dir}")

    def save_corpus(self, erb_content, prefix):
        timestamp = int(time.time())
        name = f"{prefix}_guided_{timestamp}.erb"
        path = os.path.join(CORPUS_DIR, name)
        with open(path, "w") as f:
            f.write(erb_content)
        logger.info(f"New Corpus Entry: {name}")

    def fuzz_once(self):
        target_assertion = self.scanner.get_random_assertion()
        if not target_assertion:
            logger.error("No assertions found to target!")
            return

        logger.info(f"Targeting assertion at {os.path.basename(target_assertion['file'])}:{target_assertion['line']}")
        
        # Outer loop: Try this assertion specifically multiple times (e.g., 5 iterations)
        # unless a crash is found.
        TARGET_RETRIES = 5
        
        for i in range(TARGET_RETRIES):
            logger.info(f"  >>> Sub-iteration {i+1}/{TARGET_RETRIES} for current assertion")
            
            current_erb = None
            feedback = None
            
            # Strategy Choice: Generation vs Mutation (re-evaluated per sub-iteration)
            all_seeds = glob.glob(os.path.join(SEEDS_DIR, "*.sdf")) + glob.glob(os.path.join(CORPUS_DIR, "*.erb"))
            use_mutation = (len(all_seeds) > 0) and (random.random() < 0.5)
            seed_source = None
            
            seed_content = ""
            if use_mutation:
                seed_path = random.choice(all_seeds)
                seed_source = os.path.basename(seed_path)
                logger.info(f"  Mode: MUTATION (Source: {seed_source})")
                try:
                    with open(seed_path, "r") as f:
                        seed_content = f.read()
                except Exception:
                    logger.warning("  Failed to read seed, falling back to generation.")
                    use_mutation = False

            # Inner loop: Fix syntax/validation errors for current attempt
            for attempt in range(MAX_RETRIES + 1):
                if attempt == 0:
                    if use_mutation:
                        current_erb = self.llm.mutate_seed_guided(seed_content, target_assertion)
                    else:
                        logger.info("Mode: GENERATION")
                        current_erb = self.llm.generate_guided_erb(target_assertion)
                else:
                    logger.info(f"  Attempt {attempt}: Fixing SDF/Logic...")
                    if use_mutation:
                        current_erb = self.llm.mutate_seed_guided(seed_content, target_assertion, error_feedback=feedback)
                    else:
                        current_erb = self.llm.generate_guided_erb(target_assertion, error_feedback=feedback)

                current_erb = self.inject_reproducibility(current_erb)

                sdf_name = f"fuzz_guided_{int(time.time())}.sdf"
                sdf_path = os.path.join(GENERATED_DIR, sdf_name)
                success, render_err = self.render_erb_to_sdf(current_erb, sdf_path)
                
                if not success:
                    logger.warning(f"ERB Render Failed for {sdf_name}:\n{render_err}")
                    feedback = f"ERB render failed:\n{render_err}"
                    continue 

                valid, validate_err = self.validate_sdf(sdf_path)
                if not valid:
                    # 提取关键错误信息，避免日志过长，通常最后一行或包含 Error 的行比较重要
                    err_summary = "\n".join([line for line in validate_err.split('\n') if "Error" in line or "error" in line][:5])
                    if not err_summary: err_summary = validate_err[:500]
                    
                    logger.warning(f"SDF Validation Failed for {sdf_name}:\n{err_summary}")
                    feedback = f"SDF validation failed:\n{validate_err}"
                    continue 

                logger.info(f"Running Sim: {sdf_name}")
                ret_code, stdout, stderr = self.run_simulation(sdf_path)

                sim_feedback_log = stdout + "\n" + stderr

                # Check for crashes
                # 139 = SIGSEGV (Segmentation Fault)
                # 134 = SIGABRT (Aborted, usually assert failure)
                if (ret_code != 0 and ret_code != 137 and ret_code != -9) or \
                   "Segmentation fault" in stderr or "Assertion" in stderr or "Aborted" in stderr:
                    
                    reason = f"Exit Code {ret_code}"
                    if "Assertion" in stderr:
                        reason += " (Assertion Failure)"
                    
                    self.save_crash(sdf_path, reason, sim_feedback_log, target_assertion)
                    
                    # If we crashed targeting this assertion, it's a very good test case.
                    self.save_corpus(current_erb, "crash_repro")
                    # EARLY EXIT on crash for this assertion
                    return 
                else:
                    # Check coverage increase regardless of crash
                    new_cov_lines = self.get_coverage_metrics()
                    if new_cov_lines > self.max_coverage_lines:
                        logger.info(f"Coverage Increase! {self.max_coverage_lines} -> {new_cov_lines} lines")
                        self.max_coverage_lines = new_cov_lines
                        self.save_corpus(current_erb, "cov_boost")

                    if not sim_feedback_log.strip():
                        # No logs = likely simulation ran fine but silent. Don't spam LLM with empty logs.
                        # Break inner loop to count as "success" (valid SDF produced), move to next Outer Iteration
                        if os.path.exists(sdf_path): os.remove(sdf_path)
                        break
                    
                    # Has logs but no crash? Use simulation logs as feedback for the NEXT attempt in inner loop.
                    feedback = (
                        f"Simulation ran successfully (Exit Code {ret_code}) BUT DID NOT CRASH.\n"
                        f"We need to trigger the target assertion!\n"
                        f"Simulation Output:\n{sim_feedback_log[:1000]}\n" # Truncate to avoid huge context
                        f"Please modify the parameters to be MORE EXTREME to trigger the assertion failure."
                    )
                    logger.info("  Sim ran but no crash. Feeding back logs to LLM for next attempt...")
                        
                    if os.path.exists(sdf_path): os.remove(sdf_path)
                    
                    # Continue inner loop to try forcing a crash with this feedback
                    continue

            # If we exhausted MAX_RETRIES without a valid SDF that crashes:
            # The loop ends naturally.

    def run(self):
        logger.info("Starting Assertion-Guided Fuzzer...")
        start_time = time.time()
        iteration = 0
        while True:
            if self.duration and (time.time() - start_time > self.duration):
                logger.info(f"Duration of {self.duration}s reached. Stopping fuzzer.")
                break

            iteration += 1
            logger.info(f"--- Iteration {iteration} ---")
            self.fuzz_once()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Gazebo Assertion-Guided Fuzzer")
    parser.add_argument("-t", "--time", type=int, help="Fuzzing duration in seconds", default=None)
    parser.add_argument("-f", "--file", type=str, help="Specific DART source file to target", default=None)
    args = parser.parse_args()

    fuzzer = Fuzzer(duration=args.time, target_file=args.file)
    fuzzer.run()
