# Literature Survey: Cross-Language Taint Analysis (Python & C/C++)

## 1. Introduction
The integration of high-level languages (Python) with low-level native code (C/C++) is fundamental for modern high-performance applications, especially in AI and Data Science. However, this interaction creates a "Security Blind Spot" where traditional static analysis tools cannot track data flow across the language bridge (FFI/Bindings).

## 2. Key Research & Foundational Papers

### 2.1 Caller-Sensitive Specification (CSS)
*   **Primary Reference**: *Kan, S., Gao, Y., Zhong, Z., & Sui, Y. (2024). Cross-Language Taint Analysis: Generating Caller-Sensitive Native Code Specification for Java. IEEE Transactions on Software Engineering.*
*   **Concepts Applied**: This project adapts the **CSS** methodology from Java to Python. CSS allows the analyzer to pass the "Calling Context" (taint status and variable aliasing) across the language boundary, enabling a precise analysis of native code that is specific to how it is actually called by the script.

### 2.2 Analysis of Python C Extensions
*   **Reference**: *Monat, R., Ouadjaout, A., & Miné, A. (2021). A Multilanguage Static Analysis of Python Programs with C Extensions. POPL '21.*
*   **Insights**: This research highlights the complexity of Python's Abstract Syntax Tree (AST) when interacting with C. It underscores the need for "Object Sensitivity"—tracking how Python objects are transformed and accessed within the C heap.

## 3. The Shift from FFI to Bindings
Modern development has moved from manual FFI (like `ctypes`) to automated bindings (like `pybind11` or `SWIG`). 
*   **Security Implications**: While bindings improve developer productivity, they introduce automated "Glue Code" that can hide vulnerabilities like improper type casting or buffer overflows. 
*   **Relevance of Binary Analysis**: Because source code for third-party native extensions is often unavailable, analyzing the **Binary (.dll/.so)** directly (the approach used in this project) remains the most robust way to ensure security in production environments.

## 4. Taint Analysis & Sink Detection
The literature identifies the "Source-to-Sink" model as the standard for security audits. Professional research in this field focuses on identifying:
*   **Taint Sources**: User input, network data, or system environment variables.
*   **Sensitive Sinks**: Functions in native code that handle memory or system execution (e.g., `strcpy`, `printf`, `system`, `WinExec`).

## 5. Conclusion
This survey establishes that while cross-language integration is ubiquitous, security tooling lags behind. By implementing a CSS-based pipeline for Python and C, this project addresses a critical gap identified in current academic and industrial security research.
