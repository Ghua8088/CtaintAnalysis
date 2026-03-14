# Justification: Python vs. Java for Cross-Language Taint Analysis

## 1. Overview
While the "Caller-Sensitive Specification" (CSS) model was initially popularized in a Java/JNI context by Kan et al. (2024), this project intentionally implements the pipeline using **Python**. This choice is justified by the unique security risks and architectural complexities described in the POPL '21 research by Monat et al.

## 2. Market Relevance & Attack Surface
The 2021 MOPSA paper establishes the massive real-world impact of Python-C integration:
> *"one in five of the 200 most downloaded Python libraries available on GitHub contains C code."* (Line 10-12)

By choosing Python, this project addresses the core infrastructure of modern AI/ML (NumPy, PyTorch, TensorFlow), which relies almost exclusively on Python-to-C bindings for performance.

## 3. The "Safety Inversion" Problem
In Java, many JNI errors are mitigated by strict type systems. Python, however, presents a more critical vulnerability profile:
> *"Python is safe to the extent that runtime errors... are encapsulated into exceptions... This safety property breaks when C modules are used since a runtime error in C may irremediably terminate the program or create an inconsistent state."* (Line 43-46)

Our project focuses on this "Breaking Point" where high-level script safety is lost, making the detection of native sinks (like `strcpy` or `WinExec`) more urgent than in the Java ecosystem.

## 4. Architectural Complexity (Static vs. Dynamic)
Java's JNI often uses standardized function names (e.g., `Java_Package_Class_Method`). Python’s C extensions are significantly more dynamic:
> *"Since Python is a dynamic programming language with a flexible semantics, it is not possible to analyze programs precisely in a context-insensitive fashion."* (Line 84-86)

By implementing a **Caller-Sensitive** engine for Python, we demonstrate that we can handle the most complex form of a multi-language boundary, making our solution inherently applicable to simpler, more static languages like Java.

## 5. Integer Representation Dangers
The MOPSA paper specifically warns about the silent wrap-around caused by Python-C conversion:
> *"Python integer objects... have unlimited precision, while C integers have fixed lengths (generally ranging from 8 to 64 bits) and can suffer from overflows."* (Line 47-49)

Our [binary_judge.py](cci:7://file:///d:/mini-project/binary_judge.py:0:0-0:0) explicitly tracks `PyLong_AsLong` (Line 13) to detect these "silent" overflows that Java’s stricter primitive types often avoid.
