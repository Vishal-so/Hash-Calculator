# Hash-Calculator
Cyber Security
# Hash Calculator — Cross-Platform File Integrity Tool

A cybersecurity utility for calculating and verifying cryptographic hashes of
files, text, and entire directory trees. Built entirely on Python's standard
library (`hashlib`), so it runs identically with **zero external
dependencies** on **Windows, Kali Linux, other Linux distros, and Android
(via Termux)**.

## Why this project

Hash verification is a foundational skill in cybersecurity: it's how you
detect tampered files, verify downloaded ISOs/binaries, confirm forensic
evidence integrity (chain of custody), and spot malware via hash-based
signature matching. This tool packages that workflow into a CLI (and
optional GUI) suitable for a portfolio or resume project.

## Features

- **Multiple algorithms**: MD5, SHA1, SHA256, SHA384, SHA512, SHA3-256, BLAKE2b
- **File hashing** — single file, chunked reads (safe for large files)
- **Text hashing** — hash any string directly
- **Directory hashing** — recursively hash every file in a folder tree
- **Verification** — compare a file's hash against a known/expected value
- **File comparison** — check if two files are byte-identical via hash
- **Report export** — save results as `.json` or `.csv`
- **Progress bar** for large files/directories
- **Optional Tkinter GUI** for Windows/Linux desktop use

## Requirements

- Python 3.7+
- No third-party packages required (pure standard library)
- Tkinter (only for the GUI — included by default on Windows and most Linux
  Python installs)

## Installation

### Windows
```powershell
# Python 3 ships with Tkinter by default
git clone https://github.com/Vishal-so/Hash-Calculator.git
cd hash-calculator
python hash_calculator.py --help
```

### Kali Linux / Debian-based Linux
```bash
sudo apt update
sudo apt install python3 python3-tk -y   # python3-tk only needed for GUI
git clone https://github.com/Vishal-so/Hash-Calculator.git
cd hash-calculator
python3 hash_calculator.py --help
```

### Generic Linux
```bash
python3 --version   # confirm Python 3.7+
python3 hash_calculator.py --help
```

### Android (via Termux)
```bash
pkg update
pkg install python -y
git clone https://github.com/Vishal-so/Hash-Calculator.git
cd hash-calculator
python hash_calculator.py --help
```
> Note: The GUI (`hash_calculator_gui.py`) relies on Tkinter, which isn't
> reliably available in Termux. Use the CLI on Android — every feature is
> accessible from the command line.

## Usage

### Hash a file
```bash
python3 hash_calculator.py file document.pdf
python3 hash_calculator.py file document.pdf -a sha256 sha512
python3 hash_calculator.py file large_file.iso --progress -o report.json
```

### Hash text
```bash
python3 hash_calculator.py text "password123"
```

### Hash an entire directory (recursive)
```bash
python3 hash_calculator.py dir /path/to/folder -a sha256 --progress -o report.csv
```

### Verify a file against a known hash
```bash
python3 hash_calculator.py verify ubuntu.iso a1b2c3d4... -a sha256
```
Exits with code `0` on match, `1` on mismatch — handy for scripting/CI checks.

### Compare two files
```bash
python3 hash_calculator.py compare fileA.txt fileB.txt
```

### Launch the GUI (Windows/Linux)
```bash
python3 hash_calculator_gui.py
```

## Example Output

```
File: sample.txt
Size: 20 bytes
Time: 0.0001s
  MD5       : 6d2e59730bd8fd2ae39ea94c6bd64ac3
  SHA1      : 84d3365c8eaff12bb0f5a711a12a3604a6cfcb33
  SHA256    : b0ba7d7284c3373619c3c8a3d98d761eab3f0efc76484ef1f9b9a4045a9e4a8e
```

## Project Structure

```
hash-calculator/
├── hash_calculator.py       # Core engine + CLI
├── hash_calculator_gui.py   # Optional Tkinter GUI (Windows/Linux)
└── README.md
```

## Possible Extensions (for further resume polish)

- Compare hashes against known malware hash databases (e.g. VirusTotal API,
  NSRL hash sets)
- Watch a folder in real time and alert on file changes (integrity monitoring)
- Multi-threaded hashing for faster directory scans
- Package as a standalone executable with PyInstaller for distribution

## License

MIT
