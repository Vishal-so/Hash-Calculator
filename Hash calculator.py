#!/usr/bin/env python3
"""
Hash Calculator - Cross-Platform File Integrity & Hashing Tool
================================================================

A cybersecurity utility for calculating and verifying cryptographic hashes
of files, text, and directories. Built with pure Python standard library
for maximum portability across Windows, Linux, Kali Linux, and Android
(via Termux).

Features:
    - Multiple hash algorithms (MD5, SHA1, SHA256, SHA384, SHA512, SHA3-256, BLAKE2b)
    - Single file hashing
    - Text/string hashing
    - Recursive directory hashing
    - Hash verification (compare a file against a known/expected hash)
    - File comparison (check if two files are identical via hash)
    - Report export (JSON / CSV)
    - Chunked reading so large files don't blow up memory
    - Progress indicator for large files

Author: (your name here)
License: MIT
"""

import argparse
import csv
import hashlib
import json
import os
import sys
import time
from pathlib import Path

# ----------------------------------------------------------------------
# Supported algorithms
# ----------------------------------------------------------------------
SUPPORTED_ALGORITHMS = [
    "md5", "sha1", "sha256", "sha384", "sha512", "sha3_256", "blake2b"
]

CHUNK_SIZE = 65536  # 64 KB chunks - safe for large files on all platforms


class HashCalculator:
    """Core engine for all hashing operations."""

    def __init__(self, algorithms=None):
        # Default to the most commonly required set
        self.algorithms = algorithms or ["md5", "sha1", "sha256"]
        for algo in self.algorithms:
            if algo not in SUPPORTED_ALGORITHMS:
                raise ValueError(
                    f"Unsupported algorithm '{algo}'. "
                    f"Choose from: {', '.join(SUPPORTED_ALGORITHMS)}"
                )

    # ------------------------------------------------------------------
    # File hashing
    # ------------------------------------------------------------------
    def hash_file(self, filepath, show_progress=False):
        """Compute one or more hashes for a single file."""
        filepath = Path(filepath)
        if not filepath.is_file():
            raise FileNotFoundError(f"File not found: {filepath}")

        hashers = {algo: hashlib.new(algo) for algo in self.algorithms}
        file_size = filepath.stat().st_size
        bytes_read = 0
        start_time = time.time()

        with open(filepath, "rb") as f:
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                for h in hashers.values():
                    h.update(chunk)
                bytes_read += len(chunk)
                if show_progress and file_size > 0:
                    self._print_progress(bytes_read, file_size)

        if show_progress:
            print()  # newline after progress bar

        elapsed = time.time() - start_time
        return {
            "file": str(filepath),
            "size_bytes": file_size,
            "time_seconds": round(elapsed, 4),
            "hashes": {algo: h.hexdigest() for algo, h in hashers.items()},
        }

    # ------------------------------------------------------------------
    # Text hashing
    # ------------------------------------------------------------------
    def hash_text(self, text):
        """Compute hashes for a raw text string."""
        data = text.encode("utf-8")
        result = {}
        for algo in self.algorithms:
            h = hashlib.new(algo)
            h.update(data)
            result[algo] = h.hexdigest()
        return {"text": text, "hashes": result}

    # ------------------------------------------------------------------
    # Directory hashing (recursive)
    # ------------------------------------------------------------------
    def hash_directory(self, dirpath, show_progress=False):
        """Recursively hash every file inside a directory."""
        dirpath = Path(dirpath)
        if not dirpath.is_dir():
            raise NotADirectoryError(f"Not a directory: {dirpath}")

        results = []
        all_files = [p for p in dirpath.rglob("*") if p.is_file()]
        total = len(all_files)

        for idx, filepath in enumerate(all_files, 1):
            try:
                res = self.hash_file(filepath, show_progress=False)
                results.append(res)
            except (PermissionError, OSError) as e:
                results.append({"file": str(filepath), "error": str(e)})
            if show_progress:
                print(f"\r[{idx}/{total}] Hashed: {filepath.name[:50]:<50}", end="", flush=True)

        if show_progress:
            print()
        return results

    # ------------------------------------------------------------------
    # Verification
    # ------------------------------------------------------------------
    def verify_file(self, filepath, expected_hash, algorithm="sha256"):
        """Check whether a file's hash matches an expected value."""
        if algorithm not in SUPPORTED_ALGORITHMS:
            raise ValueError(f"Unsupported algorithm: {algorithm}")

        original_algos = self.algorithms
        self.algorithms = [algorithm]
        result = self.hash_file(filepath)
        self.algorithms = original_algos

        actual_hash = result["hashes"][algorithm].lower()
        expected_hash = expected_hash.strip().lower()
        match = actual_hash == expected_hash

        return {
            "file": str(filepath),
            "algorithm": algorithm,
            "expected": expected_hash,
            "actual": actual_hash,
            "match": match,
        }

    # ------------------------------------------------------------------
    # Compare two files
    # ------------------------------------------------------------------
    def compare_files(self, file1, file2, algorithm="sha256"):
        """Check if two files are byte-for-byte identical via hashing."""
        original_algos = self.algorithms
        self.algorithms = [algorithm]
        r1 = self.hash_file(file1)
        r2 = self.hash_file(file2)
        self.algorithms = original_algos

        h1 = r1["hashes"][algorithm]
        h2 = r2["hashes"][algorithm]
        return {
            "file1": str(file1),
            "file2": str(file2),
            "algorithm": algorithm,
            "identical": h1 == h2,
            "hash1": h1,
            "hash2": h2,
        }

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _print_progress(current, total, bar_length=40):
        fraction = current / total
        filled = int(bar_length * fraction)
        bar = "#" * filled + "-" * (bar_length - filled)
        print(f"\r[{bar}] {fraction * 100:5.1f}%", end="", flush=True)


# ----------------------------------------------------------------------
# Report export
# ----------------------------------------------------------------------
def export_report(data, output_path):
    output_path = Path(output_path)
    if output_path.suffix.lower() == ".json":
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
    elif output_path.suffix.lower() == ".csv":
        rows = data if isinstance(data, list) else [data]
        # Flatten for CSV
        flat_rows = []
        for row in rows:
            flat = {"file": row.get("file"), "size_bytes": row.get("size_bytes")}
            for algo, digest in row.get("hashes", {}).items():
                flat[algo] = digest
            flat_rows.append(flat)
        if flat_rows:
            with open(output_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=flat_rows[0].keys())
                writer.writeheader()
                writer.writerows(flat_rows)
    else:
        raise ValueError("Output file must end in .json or .csv")
    print(f"[+] Report saved to: {output_path}")


# ----------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------
def build_parser():
    parser = argparse.ArgumentParser(
        prog="hash_calculator",
        description="Cross-platform hash calculator & file integrity verifier "
                    "(Windows / Linux / Kali / Android-Termux)",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # --- file ---
    p_file = subparsers.add_parser("file", help="Hash a single file")
    p_file.add_argument("path", help="Path to the file")
    p_file.add_argument("-a", "--algorithms", nargs="+", default=["md5", "sha1", "sha256"],
                         choices=SUPPORTED_ALGORITHMS)
    p_file.add_argument("-o", "--output", help="Export result to .json or .csv")
    p_file.add_argument("--progress", action="store_true", help="Show progress bar")

    # --- text ---
    p_text = subparsers.add_parser("text", help="Hash a text string")
    p_text.add_argument("value", help="Text to hash")
    p_text.add_argument("-a", "--algorithms", nargs="+", default=["md5", "sha1", "sha256"],
                         choices=SUPPORTED_ALGORITHMS)

    # --- dir ---
    p_dir = subparsers.add_parser("dir", help="Recursively hash all files in a directory")
    p_dir.add_argument("path", help="Directory path")
    p_dir.add_argument("-a", "--algorithms", nargs="+", default=["sha256"],
                        choices=SUPPORTED_ALGORITHMS)
    p_dir.add_argument("-o", "--output", help="Export results to .json or .csv")
    p_dir.add_argument("--progress", action="store_true", help="Show progress")

    # --- verify ---
    p_verify = subparsers.add_parser("verify", help="Verify a file against a known hash")
    p_verify.add_argument("path", help="Path to the file")
    p_verify.add_argument("hash", help="Expected hash value")
    p_verify.add_argument("-a", "--algorithm", default="sha256", choices=SUPPORTED_ALGORITHMS)

    # --- compare ---
    p_compare = subparsers.add_parser("compare", help="Compare two files")
    p_compare.add_argument("file1")
    p_compare.add_argument("file2")
    p_compare.add_argument("-a", "--algorithm", default="sha256", choices=SUPPORTED_ALGORITHMS)

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()

    try:
        if args.command == "file":
            calc = HashCalculator(args.algorithms)
            result = calc.hash_file(args.path, show_progress=args.progress)
            print(f"\nFile: {result['file']}")
            print(f"Size: {result['size_bytes']} bytes")
            print(f"Time: {result['time_seconds']}s")
            for algo, digest in result["hashes"].items():
                print(f"  {algo.upper():<10}: {digest}")
            if args.output:
                export_report(result, args.output)

        elif args.command == "text":
            calc = HashCalculator(args.algorithms)
            result = calc.hash_text(args.value)
            print(f"\nText: {result['text']}")
            for algo, digest in result["hashes"].items():
                print(f"  {algo.upper():<10}: {digest}")

        elif args.command == "dir":
            calc = HashCalculator(args.algorithms)
            results = calc.hash_directory(args.path, show_progress=args.progress)
            print(f"\nHashed {len(results)} file(s) in: {args.path}\n")
            for r in results:
                if "error" in r:
                    print(f"  [ERROR] {r['file']}: {r['error']}")
                else:
                    digest = list(r["hashes"].values())[0]
                    print(f"  {digest}  {r['file']}")
            if args.output:
                export_report(results, args.output)

        elif args.command == "verify":
            calc = HashCalculator()
            result = calc.verify_file(args.path, args.hash, args.algorithm)
            status = "MATCH ✔" if result["match"] else "MISMATCH ✘"
            print(f"\nFile:      {result['file']}")
            print(f"Algorithm: {result['algorithm'].upper()}")
            print(f"Expected:  {result['expected']}")
            print(f"Actual:    {result['actual']}")
            print(f"Result:    {status}")
            sys.exit(0 if result["match"] else 1)

        elif args.command == "compare":
            calc = HashCalculator()
            result = calc.compare_files(args.file1, args.file2, args.algorithm)
            status = "IDENTICAL ✔" if result["identical"] else "DIFFERENT ✘"
            print(f"\nFile 1: {result['file1']}")
            print(f"  {result['hash1']}")
            print(f"File 2: {result['file2']}")
            print(f"  {result['hash2']}")
            print(f"Result: {status}")
            sys.exit(0 if result["identical"] else 1)

    except (FileNotFoundError, NotADirectoryError, ValueError) as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        sys.exit(2)
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user.")
        sys.exit(130)


if __name__ == "__main__":
    main()