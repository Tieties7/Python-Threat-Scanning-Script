#!/usr/bin/env python3
"""
Git-Ready Python Static Threat & Secret Scanner.
Detects hardcoded secrets, insecure function calls, and risky configurations.
Exits with code 1 if findings meet or exceed the configured severity threshold.
"""

import argparse
import ast
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import List, Set

# Severity levels mapped to numeric weights for threshold comparison
SEVERITY_WEIGHTS = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

# Directories and extensions to skip during traversal
IGNORED_DIRS: Set[str] = {
    ".git",
    ".github",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    "env",
    "dist",
    "build",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
}

BINARY_EXTENSIONS: Set[str] = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip",
    ".tar", ".gz", ".exe", ".dll", ".so", ".dylib", ".pyc",
    ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".db", ".sqlite",
}

# Regex signatures for secret and vulnerability scanning across all file types
SECRET_PATTERNS = [
    {
        "id": "SEC-001",
        "name": "AWS Access Key ID",
        "severity": "CRITICAL",
        "pattern": re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    },
    {
        "id": "SEC-002",
        "name": "Private Key Block",
        "severity": "CRITICAL",
        "pattern": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    },
    {
        "id": "SEC-003",
        "name": "Generic High-Entropy API/Secret Assignment",
        "severity": "HIGH",
        "pattern": re.compile(
            r"(?i)(?:api_key|apikey|secret_key|auth_token|access_token|password|passwd|pwd)"
            r"\s*[:=]\s*['\"]([A-Za-z0-9_\-\/+\=]{16,})['\"]"
        ),
    },
    {
        "id": "SEC-004",
        "name": "GitHub Personal Access Token",
        "severity": "CRITICAL",
        "pattern": re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}\b"),
    },
    {
        "id": "SEC-005",
        "name": "Slack Webhook URL",
        "severity": "HIGH",
        "pattern": re.compile(r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+"),
    },
    {
        "id": "CFG-001",
        "name": "Hardcoded Internal/Loopback Binding (0.0.0.0)",
        "severity": "LOW",
        "pattern": re.compile(r"['\"]0\.0\.0\.0['\"]"),
    },
]


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    file_path: str
    line_number: int
    snippet: str


class PythonASTScanner(ast.NodeVisitor):
    """Inspects Python AST nodes for dangerous execution patterns and weak crypto."""

    def __init__(self, file_path: str, source_lines: List[str]):
        self.file_path = file_path
        self.source_lines = source_lines
        self.findings: List[Finding] = []

    def _add_finding(self, rule_id: str, severity: str, title: str, node: ast.AST) -> None:
        line_no = getattr(node, "lineno", 1)
        snippet = (
            self.source_lines[line_no - 1].strip()
            if 0 < line_no <= len(self.source_lines)
            else ""
        )
        self.findings.append(
            Finding(
                rule_id=rule_id,
                severity=severity,
                title=title,
                file_path=self.file_path,
                line_number=line_no,
                snippet=snippet[:120],
            )
        )

    def visit_Call(self, node: ast.Call) -> None:
        func_name = self._get_func_name(node.func)

        # 1. Arbitrary Code Execution
        if func_name in {"eval", "exec"}:
            self._add_finding(
                "PY-001",
                "HIGH",
                f"Dangerous built-in function '{func_name}()' detected",
                node,
            )

        # 2. Insecure Deserialization
        elif func_name in {"pickle.loads", "pickle.load", "cPickle.loads", "yaml.load"}:
            # Check if yaml.load explicitly passes SafeLoader
            if func_name == "yaml.load":
                has_safe_loader = any(
                    kw.arg == "Loader" and "SafeLoader" in ast.dump(kw.value)
                    for kw in node.keywords
                )
                if not has_safe_loader:
                    self._add_finding(
                        "PY-002",
                        "HIGH",
                        "Unsafe 'yaml.load()' without SafeLoader",
                        node,
                    )
            else:
                self._add_finding(
                    "PY-003",
                    "HIGH",
                    f"Insecure deserialization via '{func_name}()'",
                    node,
                )

        # 3. Command Injection via shell=True
        elif func_name in {
            "subprocess.Popen",
            "subprocess.call",
            "subprocess.run",
            "subprocess.check_output",
            "subprocess.check_call",
        }:
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._add_finding(
                        "PY-004",
                        "HIGH",
                        f"Command injection risk: '{func_name}()' called with shell=True",
                        node,
                    )

        elif func_name in {"os.system", "os.popen"}:
            self._add_finding(
                "PY-005",
                "MEDIUM",
                f"OS command execution via '{func_name}()'",
                node,
            )

        # 4. Weak Cryptographic Hashes
        elif func_name in {"hashlib.md5", "hashlib.sha1"}:
            self._add_finding(
                "PY-006",
                "MEDIUM",
                f"Weak cryptographic hash function '{func_name}()'",
                node,
            )

        # 5. Disabled TLS Certificate Verification
        elif func_name in {"requests.get", "requests.post", "requests.put", "requests.delete", "requests.request"}:
            for kw in node.keywords:
                if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    self._add_finding(
                        "PY-007",
                        "MEDIUM",
                        f"TLS certificate verification disabled ('verify=False') in '{func_name}()'",
                        node,
                    )

        self.generic_visit(node)

    def _get_func_name(self, node: ast.expr) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            parent = self._get_func_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr
        return ""


def scan_file(file_path: Path, repo_root: Path) -> List[Finding]:
    """Runs regex and AST checks on a single file."""
    findings: List[Finding] = []
    rel_path = str(file_path.relative_to(repo_root))

    try:
        content = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return findings

    lines = content.splitlines()

    # 1. Line-by-line regex scanning (all text files)
    for idx, line in enumerate(lines, start=1):
        # Allow inline suppression comment
        if "nosec" in line or "threat-scanner: ignore" in line:
            continue

        for rule in SECRET_PATTERNS:
            if rule["pattern"].search(line):
                findings.append(
                    Finding(
                        rule_id=rule["id"],
                        severity=rule["severity"],
                        title=rule["name"],
                        file_path=rel_path,
                        line_number=idx,
                        snippet=line.strip()[:120],
                    )
                )

    # 2. AST scanning (Python files only)
    if file_path.suffix == ".py":
        try:
            tree = ast.parse(content, filename=rel_path)
            ast_scanner = PythonASTScanner(rel_path, lines)
            ast_scanner.visit(tree)
            for f in ast_scanner.findings:
                # Respect inline suppression on the flagged line
                if "nosec" not in f.snippet and "threat-scanner: ignore" not in f.snippet:
                    findings.append(f)
        except SyntaxError:
            # Skip unparseable Python files (e.g., templates or Python 2 legacy scripts)
            pass

    return findings


def walk_repository(target_path: Path) -> List[Finding]:
    """Recursively scans all eligible files in the target directory or file."""
    all_findings: List[Finding] = []

    if target_path.is_file():
        return scan_file(target_path, target_path.parent)

    for root, dirs, files in os.walk(target_path):
        # Prune ignored directories in-place
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]

        for filename in files:
            file_path = Path(root) / filename
            if file_path.suffix.lower() in BINARY_EXTENSIONS:
                continue
            # Avoid scanning the scanner itself
            if file_path.resolve() == Path(__file__).resolve():
                continue

            all_findings.extend(scan_file(file_path, target_path))

    return all_findings


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Static threat and secret scanner for Git repositories."
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Path to the repository or file to scan (default: current directory)",
    )
    parser.add_argument(
        "--fail-on",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default="HIGH",
        help="Minimum severity level that triggers a non-zero exit code (default: HIGH)",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )
    args = parser.parse_args()

    target = Path(args.path).resolve()
    if not target.exists():
        print(f"Error: Target path '{target}' does not exist.", file=sys.stderr)
        return 2

    findings = walk_repository(target)
    findings.sort(key=lambda f: (-SEVERITY_WEIGHTS[f.severity], f.file_path, f.line_number))

    if args.format == "json":
        print(json.dumps([asdict(f) for f in findings], indent=2))
    else:
        if not findings:
            print(f"[OK] No threats or hardcoded secrets detected in '{target}'.")
        else:
            print(f"[!] Found {len(findings)} potential issue(s) in '{target}':\n")
            for f in findings:
                print(f"[{f.severity}] ({f.rule_id}) {f.title}")
                print(f"    Location: {f.file_path}:{f.line_number}")
                print(f"    Code:     {f.snippet}\n")

    threshold = SEVERITY_WEIGHTS[args.fail_on]
    blocking_issues = [f for f in findings if SEVERITY_WEIGHTS[f.severity] >= threshold]

    if blocking_issues:
        if args.format == "text":
            print(
                f"FAILED: {len(blocking_issues)} issue(s) met or exceeded the '{args.fail_on}' severity threshold."
            )
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
