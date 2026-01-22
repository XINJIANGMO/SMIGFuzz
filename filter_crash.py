import argparse
import os
import re
from typing import Dict, Tuple, Optional


ASSERTION_RE = re.compile(r"Assertion\s*`([^']+)'")
HEX_ADDR_RE = re.compile(r"0x[0-9a-fA-F]+")
NUMBER_RE = re.compile(r"\b[0-9]{2,}\b")


def parse_log(path: str) -> Tuple[bool, str, str]:
    """解析单个 error.log，返回 (has_assert, assert_expr, normalized_stack)."""
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        content = f.read()

    # 是否有断言失败 & 断言表达式
    has_assert = "Assertion `" in content
    assert_expr = ""
    m = ASSERTION_RE.search(content)
    if m:
        assert_expr = m.group(1).strip()

    # 提取调用栈
    stack_start = content.find("Stack trace (most recent call last):")
    normalized_stack = ""
    if stack_start != -1:
        stack_text = content[stack_start:].splitlines()[1:]  # 跳过 "Stack trace..." 这一行
        norm_lines = []
        for line in stack_text:
            # 归一化地址和数字，避免地址/PID 差异导致认为是不同 crash
            l = HEX_ADDR_RE.sub("0xADDR", line)
            l = NUMBER_RE.sub("N", l)
            norm_lines.append(l.strip())
        normalized_stack = "\n".join(norm_lines).strip()

    return has_assert, assert_expr, normalized_stack


def collect_crashes(root: str, log_name: str = "error.log") -> None:
    """遍历 root 下所有 log_name 文件，按 crash key 去重并打印结果。"""
    CrashKey = Tuple[bool, str, str]
    seen: Dict[CrashKey, str] = {}
    duplicates: Dict[str, str] = {}

    for dirpath, _, filenames in os.walk(root):
        for fname in filenames:
            if fname != log_name:
                continue
            fpath = os.path.join(dirpath, fname)
            try:
                has_assert, assert_expr, norm_stack = parse_log(fpath)
            except Exception as e:
                print(f"[WARN] 解析失败: {fpath}: {e}")
                continue

            key: CrashKey = (has_assert, assert_expr, norm_stack)
            if key in seen:
                duplicates[fpath] = seen[key]
            else:
                seen[key] = fpath

    print("=== 唯一 crash 日志（每种 crash 保留一个） ===")
    for rep in seen.values():
        print(rep)

    print("\n=== 重复 crash 日志（与已有日志等价） ===")
    for dup, rep in duplicates.items():
        print(f"{dup}  ->  {rep}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="根据调用栈与断言信息筛选、去重 fuzz crash 日志"
    )
    parser.add_argument(
        "root",
        nargs="?",
        default=".",
        help="递归扫描的根目录，默认当前目录",
    )
    parser.add_argument(
        "--log-name",
        default="error.log",
        help="要匹配的日志文件名，默认 error.log",
    )
    args = parser.parse_args()
    collect_crashes(args.root, args.log_name)


if __name__ == "__main__":
    main()
