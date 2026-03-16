# Solutions for Cross-Language Vulnerabilities

Here are the standard mitigations for the vulnerabilities detected by the CLTA tool.

## 1. Python-Side Mitigation: Input Validation
The most effective first line of defense is to validate data at the language boundary before it crosses into the native binary.

**Original (Vulnerable) - `implementation/target_script.py`:**
```python
user_secret = input("Enter command to run: ")
# ...
lib.vulnerable_copy(user_secret) 
```

**Fixed (Sanitized):**
```python
user_secret = input("Enter command to run: ")

# MITIGATION 1: Length Check
# The C buffer is size 10. We must enforce this limit in Python.
MAX_SAFE_LENGTH = 9 # Leave room for null terminator
if len(user_secret) > MAX_SAFE_LENGTH:
    print(f"Error: Input too long! Max {MAX_SAFE_LENGTH} chars.")
    sys.exit(1)

# MITIGATION 2: Content Allowlisting (for Command Injection)
import re
if not re.match("^[a-zA-Z0-9 ]+$", user_secret):
    print("Error: Invalid characters detected.")
    sys.exit(1)

lib.vulnerable_copy(user_secret.encode('utf-8'))
```

## 2. C-Side Mitigation: Safe API Usage
Native code should never trust external input, even from a "safe" language like Python.

**Original (Vulnerable) - `implementation/vulnerable_lib.c`:**
```c
EXPORT void vulnerable_copy(char *input) {
    char buffer[10];
    strcpy(buffer, input); // VULNERABILITY: Unbounded copy
    printf("Copied: %s\n", buffer);
}
```

**Fixed (Safe):**
```c
EXPORT void vulnerable_copy_fixed(char *input) {
    char buffer[10];
    
    // MITIGATION: Use strncpy or explicit bounds check
    // sizeof(buffer) - 1 ensures we always have space for \0
    strncpy(buffer, input, sizeof(buffer) - 1);
    buffer[sizeof(buffer) - 1] = '\0'; // Guarantee null-termination
    
    printf("Safe Copied: %s\n", buffer);
}
```

## 3. Architecture Mitigation: Safer Python APIs
Avoid using raw C-compatible OS APIs (`WinExec`, `system`) when Python provides safer abstractions.

**Original (Vulnerable):**
```python
kernel32.WinExec(user_secret, 1)
```

**Fixed (Modern Python):**
```python
import subprocess
# MITIGATION: shell=False prevents command injection by treating args as data, not code.
subprocess.run(["echo", user_secret], shell=False) 
```
