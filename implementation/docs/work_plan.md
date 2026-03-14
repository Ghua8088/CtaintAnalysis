# Project Work Plan: Systemcy Pipeline

## Goal
To develop a 3-phase cross-language taint analysis tool that tracks data flow from Python scripts through C/C++ native extensions to detect security vulnerabilities.

---

## Phase 1: The Spy (Python AST Analysis)
**Objective**: Identify where "dirty" data starts and how it reaches the native boundary.
*   [ ] **Source Identification**: Map Python input functions (`input()`, `sys.argv`, etc.).
*   [ ] **Taint Tracking**: Implement a propagation engine using the `ast` module to follow variables.
*   [ ] **Alias Analysis**: Detect when multiple variables point to the same tainted object.
*   [ ] **Bridge Specification**: Generate a JSON report (CSS) describing which tainted variables are passed to which native functions.

## Phase 2: The Judge (Native Binary Analysis)
**Objective**: Analyze the "Black Box" DLL to find dangerous usage of data.
*   [ ] **Binary Disassembly**: Use the `Capstone` engine to read machine code from `.dll` or `.so` files.
*   [ ] **Static Flow Analysis**: Trace how parameters passed from Python move through the native function's registers and stack.
*   [ ] **Sink Detection**: Flag data reaching high-risk APIs (e.g., `printf` for leaks, `strcpy` for overflows).

## Phase 3: The Systemcy Loop (Orchestration)
**Objective**: Correlate findings and report to the user.
*   [ ] **Cross-Language Mapping**: Match the "Red Tags" from the Spy with the "Sinks" from the Judge.
*   [ ] **Vulnerability Scoring**: Categorize findings by severity (e.g., Command Injection vs. Data Leak).
*   [ ] **User Reporting**: Map binary vulnerabilities back to the specific line numbers in the original Python source code.

## Phase 4: Validation & Testing
*   [ ] **Baseline Testing**: Create a `vulnerable_lib.c` with intentional bugs.
*   [ ] **Pipeline Verification**: Run the full `systemcy.py` loop to ensure end-to-end detection.
*   [ ] **False Positive Audit**: Refine the analysis to reduce "noise" in complex scripts.

---

## Timeline (Estimated)
1.  **Week 1**: Complete Phase 1 (Python AST Tracker).
2.  **Week 2**: Complete Phase 2 (Binary Sink Detector).
3.  **Week 3**: Integrate Phase 3 and build the demo environment.
4.  **Week 4**: Final testing, documentation, and literature survey finalization.
