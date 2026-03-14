# Systemcy: Cross-Language Taint Analysis
[![Security: Validated](https://img.shields.io/badge/Security-Validated-brightgreen.svg)]()
[![Type: Research Implementation](https://img.shields.io/badge/Type-Research--PoC-blue.svg)]()

**Systemcy** is an advanced security analysis pipeline designed to detect vulnerabilities that span the boundary between high-level languages (Python) and low-level native code (C/C++ DLLs). 

Inspired by the IEEE paper *"Cross-Language Taint Analysis: Generating Caller-Sensitive Native Code Specification for Java"*, this project implements a **Caller-Sensitive Specification (CSS)** methodology to track data flow through "Black Box" binary extensions.

---

##  The Core Innovation: CSS
Most security tools suffer from **monolingual blindness**. They can analyze Python code OR C code, but they cannot see how tainted data flows *between* them. 

Systemcy solves this by passing **Calling Context** (Taint status and Aliasing relationships) across the language bridge. This allows for deep, accurate analysis of DLLs without the noise of analyzing unreachable code paths.

---

##  Architecture: The 3-Phase Pipeline

### Phase 1: The Spy (`spy.py`)
Analyzes the Python **Abstract Syntax Tree (AST)** to identify:
*   **Taint Sources**: Data entering the system via `input()`, `sys.argv`, or network sockets.
*   **Propagation**: Tracking how that data moves through Python variables (`x = tainted_var`).
*   **Aliasing**: Detecting when multiple variables point to the same tainted object (`user = secret; login = user`).
*   **Boundary Crossing**: Identifying calls to `ctypes` functions and packaging them into a **Bridge Specification**.

### Phase 2: The Judge (`binary_judge.py`)
A deep-binary analyzer that takes the Bridge Specification and inspects the native DLL:
*   **Binary Disassembly**: Uses the `Capstone` engine to disassemble the exported C functions.
*   **Flow Tracing**: Traces jumps and calls within the machine code to find "Sinks".
*   **Sink Detection**: Identifies if data reaches dangerous APIs like `printf` (Leaks), `strcpy` (Corruption), or `WinExec` (Command Injection).

### Phase 3: The Systemcy Loop (`systemcy.py`)
The orchestrator that manages the feedback loop, correlating binary findings back to specific lines of Python source code.

---

## Project Structure

| File | Description |
| :--- | :--- |
| `spy.py` | Python AST analyzer (Phase 1). |
| `binary_judge.py` | Native binary analyzer (Phase 2). |
| `systemcy.py` | Main pipeline orchestrator. |
| `target_script.py` | Demonstration script with intentional vulnerabilities. |
| `vulnerable_lib.c` | Source code for the sample C library. |
| `vulnerable_lib.dll` | The compiled binary extension analyzed by the Judge. |

---

##  Getting Started

### Prerequisites
*   Python 3.8+
*   `pip install pefile capstone`

### Running the Analysis
To execute the full cross-language validation:
```powershell
python systemcy.py
```

---

## Security Validation Results
In a typical trial, Systemcy identifies:
1.  **Confidentiality Leaks**: User input flowing into `printf` or `fwrite` inside a DLL.
2.  **Memory Corruption**: Python strings overflowing fixed-length buffers in C via `strcpy`.
3.  **Command Injection**: Tainted Python variables reaching `WinExec` or `system()` calls.

---

##  Academic Reference
This project is an implementation of the principles found in:
> *Kan, S., Gao, Y., Zhong, Z., & Sui, Y. (2024). Cross-Language Taint Analysis: Generating Caller-Sensitive Native Code Specification for Java. IEEE Transactions on Software Engineering.*

---
