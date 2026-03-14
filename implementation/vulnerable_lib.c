#define EXPORT __declspec(dllexport)
#include <stdio.h>
#include <string.h>

/**
 * A simple C function that takes a string.
 * This represents a "Callee" in our cross-language analysis.
 * If 'input' is tainted, passing it to printf is a leak.
 */
EXPORT void process_data(char *input) {
    printf("DEBUG: Processing data: %s\n", input); // Potential Leak (Sink)
}

/**
 * VULNERABILITY: Buffer Overflow
 * If 'input' is tainted and longer than 10 chars, it overflows 'buffer'.
 */
EXPORT void vulnerable_copy(char *input) {
    char buffer[10];
    strcpy(buffer, input); // SINK: Memory Corruption
    printf("Copied: %s\n", buffer);
}

/**
 * SAFE: Uses length limit
 */
EXPORT void safe_copy(char *input, int length) {
    char buffer[10];
    if (length < 10) {
        memcpy(buffer, input, length);
        buffer[length] = '\0';
        printf("Safe Copied: %s\n", buffer);
    }
}
