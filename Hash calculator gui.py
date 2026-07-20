#!/usr/bin/env python3
"""
Hash Calculator GUI (Windows / Linux / Kali)
=============================================
A simple Tkinter front-end for hash_calculator.py.
Tkinter ships with standard Python on Windows and most Linux distros,
so no extra install is needed. (Not used on Android - use the CLI
via Termux there instead; Tkinter isn't reliably available on Android.)
"""

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from hash_calculator import HashCalculator, SUPPORTED_ALGORITHMS


class HashCalculatorGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Hash Calculator - File Integrity Tool")
        self.root.geometry("640x420")
        self.root.resizable(False, False)

        self.filepath = tk.StringVar()

        # --- File selection row ---
        frame_top = tk.Frame(root, padx=10, pady=10)
        frame_top.pack(fill="x")

        tk.Label(frame_top, text="File:").pack(side="left")
        tk.Entry(frame_top, textvariable=self.filepath, width=60).pack(
            side="left", padx=5
        )
        tk.Button(frame_top, text="Browse...", command=self.browse_file).pack(
            side="left"
        )

        # --- Algorithm checkboxes ---
        frame_algos = tk.LabelFrame(root, text="Algorithms", padx=10, pady=10)
        frame_algos.pack(fill="x", padx=10, pady=5)

        self.algo_vars = {}
        for i, algo in enumerate(SUPPORTED_ALGORITHMS):
            var = tk.BooleanVar(value=algo in ("md5", "sha1", "sha256"))
            self.algo_vars[algo] = var
            tk.Checkbutton(frame_algos, text=algo.upper(), variable=var).grid(
                row=i // 4, column=i % 4, sticky="w", padx=5
            )

        # --- Action button ---
        tk.Button(
            root, text="Calculate Hash", command=self.calculate, bg="#2e7d32", fg="white"
        ).pack(pady=10)

        # --- Results ---
        frame_results = tk.LabelFrame(root, text="Results", padx=10, pady=10)
        frame_results.pack(fill="both", expand=True, padx=10, pady=5)

        self.result_text = tk.Text(frame_results, height=10, wrap="word")
        self.result_text.pack(fill="both", expand=True)

        # --- Verify section ---
        frame_verify = tk.LabelFrame(root, text="Verify Against Known Hash", padx=10, pady=10)
        frame_verify.pack(fill="x", padx=10, pady=5)

        self.expected_hash = tk.StringVar()
        tk.Entry(frame_verify, textvariable=self.expected_hash, width=55).pack(
            side="left", padx=5
        )
        tk.Button(frame_verify, text="Verify", command=self.verify).pack(side="left")

    def browse_file(self):
        path = filedialog.askopenfilename()
        if path:
            self.filepath.set(path)

    def calculate(self):
        path = self.filepath.get().strip()
        if not path:
            messagebox.showwarning("No file", "Please select a file first.")
            return

        selected = [a for a, v in self.algo_vars.items() if v.get()]
        if not selected:
            messagebox.showwarning("No algorithm", "Select at least one algorithm.")
            return

        try:
            calc = HashCalculator(selected)
            result = calc.hash_file(path)
        except Exception as e:
            messagebox.showerror("Error", str(e))
            return

        self.result_text.delete("1.0", tk.END)
        self.result_text.insert(tk.END, f"File: {result['file']}\n")
        self.result_text.insert(tk.END, f"Size: {result['size_bytes']} bytes\n\n")
        for algo, digest in result["hashes"].items():
            self.result_text.insert(tk.END, f"{algo.upper():<10}: {digest}\n")

    def verify(self):
        path = self.filepath.get().strip()
        expected = self.expected_hash.get().strip()
        if not path or not expected:
            messagebox.showwarning("Missing info", "Provide both a file and an expected hash.")
            return
        try:
            calc = HashCalculator()
            algo = "sha256" if len(expected) == 64 else (
                "md5" if len(expected) == 32 else "sha1" if len(expected) == 40 else "sha256"
            )
            result = calc.verify_file(path, expected, algorithm=algo)
        except Exception as e:
            messagebox.showerror("Error", str(e))
            return

        if result["match"]:
            messagebox.showinfo("Verified", f"✔ MATCH using {algo.upper()}")
        else:
            messagebox.showerror("Mismatch", f"✘ MISMATCH using {algo.upper()}")


if __name__ == "__main__":
    root = tk.Tk()
    app = HashCalculatorGUI(root)
    root.mainloop()