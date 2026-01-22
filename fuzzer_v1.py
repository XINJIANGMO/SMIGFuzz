import os
import sys
import argparse
import subprocess
import random
import time
import shutil
import glob
import logging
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

# Files
COV_LOG_FILE = "cov_line.txt"  # <--- 新增：覆盖率统计文件

# Execution Settings
GZ_SIM_CMD = f"gz sim"
GZ_CHECK_CMD = f"gz sdf -k"      
LCOV_CMD = "lcov"

SIM_ITERATIONS = "2000"  
TIMEOUT_SEC = 300         
MAX_RETRIES = 3          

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

    def generate_erb(self, seed_content, filename, error_feedback=None):
        logger.debug(f"Preparing API request for seed: {filename}")
        logger.debug(f"Seed content (truncated): {seed_content[:200]}...")  # 截断长内容

        if error_feedback:
            logger.debug(f"Error feedback provided: {error_feedback}")

        system_prompt = (
            "You are a Vulnerability Researcher targeting the Gazebo Physics Engine (gz-sim). "
            "Your OBJECTIVE is to generate 'poisoned' SDF files that trigger Segmentation Faults (Segfaults), Assertions, or Infinite Loops.\n"
            "Strategy:\n"
            "1. **Valid Syntax, Lethal Semantics**: The XML must be valid (to pass the parser), but the logical values should be extreme or illegal.\n"
            "2. **Numerical Extremes**: Don't just use random ranges. Actively use `choose()` to inject edge cases:\n"
            "   - **Zero/Negative**: Mass = 0, Mass = -1.0, Friction = -5.0 (Physics breakers).\n"
            "   - **Singularities**: Inertia Ixx = 0 (causes division by zero), Size = 0 0 0.\n"
            "   - **Overflows**: Values near 1e308 or 1e-308.\n"
            "   - **NaN/Inf**: If possible, try injecting 'NaN' or 'Inf' strings to test parser robustness.\n"
            "3. **Structural Stress**: If you see lists (like points), drastically increase their count using loops.\n"
            "4. **Helpers Usage**:\n"
            "   - Use `choose(0, -1, 1e9, 1e-9, 0.0001)` for critical properties.\n"
            "   - Use `r(min, max)` only for coordinate randomization (poses).\n"
            "5. **Output**: Raw ERB content only (no markdown).\n"
        )

        user_content = f"Here is the seed file '{filename}':\n\n{seed_content}"

        if error_feedback:
            user_content += f"\n\n[PREVIOUS ATTEMPT FAILED]\nError Log:\n{error_feedback}\nPlease FIX the ERB template."

        try:
            response = self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_content}
                ],
                temperature=0.8,
                timeout=30  # 添加超时时间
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

    def setup_directories(self):
        logger.debug("Setting up directories...")
        for d in [SEEDS_DIR, GENERATED_DIR, CRASHES_DIR, CORPUS_DIR, COVERAGE_DIR]:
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
            with open(output_path, "w") as f_out:
                subprocess.run(["erb", erb_tmp], stdout=f_out, stderr=subprocess.PIPE, check=True, text=True)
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

    def run_simulation(self, sdf_path):
        logger.debug(f"Running simulation on SDF file: {sdf_path}")
        cmd = f"{GZ_SIM_CMD} -r -s --iterations {SIM_ITERATIONS} {sdf_path}"
        try:
            proc = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                stdout, stderr = proc.communicate(timeout=TIMEOUT_SEC)
            except subprocess.TimeoutExpired:
                proc.kill()
                stdout, stderr = proc.communicate()
            if proc.returncode == 0:
                logger.debug(f"Simulation completed successfully: {sdf_path}")
            else:
                logger.warning(f"Simulation failed with code {proc.returncode}: {stderr}")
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
                import re
                # 正则解释: 匹配 "lines" 后跟任意字符, 接着是百分比, 然后是 "(数字"
                match = re.search(r"lines\.*:\s+[\d.]+\%\s+\((\d+)\s+of", result)
                if match:
                    total_covered_lines = int(match.group(1))
                    
            except subprocess.CalledProcessError as e:
                # 如果 info 文件为空或损坏，lcov --summary 可能会报错，这里做容错处理
                logger.warning(f"LCOV Summary failed (likely empty tracefile): {e.output.strip()}")
            except Exception as e:
                logger.error(f"Error parsing lcov summary: {e}")

        # 3. Append to Log File
        try:
            with open(COV_LOG_FILE, "a") as f:
                f.write(f"{int(time.time())},{total_covered_lines}\n")
        except Exception as e:
            logger.error(f"Failed to write to cov log: {e}")

        logger.debug(f"Total covered lines: {total_covered_lines}")
        return total_covered_lines

    def save_crash(self, sdf_path, reason, logs):
        # Find next available fuzz_N directory
        idx = 0
        while True:
             candidate = os.path.join(CRASHES_DIR, f"fuzz_{idx}")
             if not os.path.exists(candidate):
                 save_dir = candidate
                 break
             idx += 1
        
        os.makedirs(save_dir, exist_ok=True)
        shutil.copy(sdf_path, os.path.join(save_dir, "crash.sdf"))
        with open(os.path.join(save_dir, "error.log"), "w") as f:
            f.write(f"Reason: {reason}\n\nLogs:\n{logs}")
        logger.critical(f"CRASH DETECTED! Saved to {save_dir}")

    def save_corpus(self, erb_content, original_name):
        timestamp = int(time.time())
        name = f"{original_name}_cov_{timestamp}.erb"
        path = os.path.join(CORPUS_DIR, name)
        with open(path, "w") as f:
            f.write(erb_content)
        logger.info(f"New Corpus Entry (Coverage Up): {name}")

    def fuzz_one_seed(self, seed_path):
        logger.info(f"Fuzzing seed: {seed_path}")
        seed_name = os.path.basename(seed_path)
        with open(seed_path, "r") as f:
            content = f.read()

        logger.debug(f"Seed content (truncated): {content[:200]}...")  # 截断长内容
        current_erb = None
        feedback = None

        for attempt in range(MAX_RETRIES + 1):
            logger.debug(f"Fuzzing attempt {attempt} for seed: {seed_path}")
            if attempt == 0:
                current_erb = self.llm.generate_erb(content, seed_name)
            else:
                logger.warning(f"  Attempt {attempt}: Fixing SDF...")
                current_erb = self.llm.generate_erb(content, seed_name, error_feedback=feedback)

            current_erb = self.inject_reproducibility(current_erb)

            sdf_name = f"fuzz_{int(time.time())}.sdf"
            sdf_path = os.path.join(GENERATED_DIR, sdf_name)
            success, render_err = self.render_erb_to_sdf(current_erb, sdf_path)
            
            if not success:
                feedback = f"ERB render failed:\n{render_err}"
                logger.debug(f"Render failed. Feedback length={len(feedback)}")
                continue 

            valid, validate_err = self.validate_sdf(sdf_path)
            if not valid:
                feedback = f"SDF validation failed:\n{validate_err}"
                logger.debug(f"Validation failed. Feedback length={len(feedback)}")
                continue 

            logger.info(f"Running Sim: {sdf_name}")
            ret_code, stdout, stderr = self.run_simulation(sdf_path)

            if (ret_code != 0 and ret_code != 137 and ret_code != -9) or \
               "Segmentation fault" in stderr or "Assertion" in stderr:
                feedback = f"Simulation crashed with code {ret_code}.\nSTDERR:\n{stderr}"
                self.save_crash(sdf_path, f"Exit Code {ret_code}", stdout + "\n" + stderr)
                return 

            # Check Coverage Lines
            new_cov_lines = self.get_coverage_metrics()
            
            if new_cov_lines > self.max_coverage_lines:
                logger.info(f"Coverage Increase! {self.max_coverage_lines} -> {new_cov_lines} lines")
                self.max_coverage_lines = new_cov_lines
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
            logger.debug(f"Seed count={len(seeds)}, corpus count={len(corpus)}")

            iteration += 1
            logger.info(f"--- Iteration {iteration} ---")
            
            if corpus and random.random() < 0.3:
                logger.debug("Using evolved corpus for fuzzing.")
                target = random.choice(corpus)
                logger.info(f"Target: Evolved Corpus {os.path.basename(target)}")
                with open(target, "r") as f:
                    erb_content = f.read()
                
                erb_content = self.inject_reproducibility(erb_content)
                sdf_path = os.path.join(GENERATED_DIR, f"fuzz_corpus_{iteration}.sdf")
                success, _ = self.render_erb_to_sdf(erb_content, sdf_path)
                if success:
                    self.run_simulation(sdf_path)
                    new_cov = self.get_coverage_metrics()
                    if new_cov > self.max_coverage_lines:
                         self.max_coverage_lines = new_cov
                         logger.info(f"Corpus Run Increased Coverage: -> {new_cov}")
                    if os.path.exists(sdf_path): os.remove(sdf_path)
            else:
                logger.debug("Using seed for fuzzing.")
                if not seeds:
                    logger.error("No seeds found!")
                    break
                target = random.choice(seeds)
                logger.info(f"Target: Seed {os.path.basename(target)}")
                self.fuzz_one_seed(target)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Gazebo Fuzzer")
    parser.add_argument("-t", "--time", type=int, help="Fuzzing duration in seconds", default=None)
    args = parser.parse_args()

    fuzzer = Fuzzer(duration=args.time)
    fuzzer.run()
