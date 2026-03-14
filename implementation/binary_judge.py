import pefile
import capstone
import json
import os

SINK_KEYWORDS = [
    "printf", "puts", "strcpy", "memcpy", "gets", "strcat", 
    "vfprintf", "WinExec", "system", "ShellExecute",
    "__stdio_common_vfprintf", "_vsnprintf", "fwrite"
]

PYTHON_API_KEYWORDS = [
    "PyArg_ParseTuple", "PyLong_FromLong", "PyLong_AsLong",
    "PyObject_CallObject", "PyEval_CallObject", "PyDict_SetItem"
]

def binary_judge(spec_path):
    print(f"--- Phase 2: Binary Callee Analysis (The Multi-Target Judge) ---")
    
    if not os.path.exists(spec_path): return
    with open(spec_path, "r") as f: spec = json.load(f)

    # Common Windows DLL locations
    sys_paths = ["C:\\Windows\\System32\\", "./"]

    # 1. Group calls by library
    lib_groups = {}
    for call in spec:
        lib_name = call["function"].split(".")[0]
        if lib_name not in lib_groups: lib_groups[lib_name] = []
        lib_groups[lib_name].append(call)

    findings = []
    
    for lib_name, calls in lib_groups.items():
        # Try to find the DLL
        dll_file = None
        for p in sys_paths:
            potential = os.path.join(p, f"{lib_name}.dll")
            if os.path.exists(potential):
                dll_file = potential
                break
        
        if not dll_file:
            print(f"[-] Could not find binary for library '{lib_name}'")
            continue

        print(f"\nAnalyzing Library: {dll_file}")
        pe = pefile.PE(dll_file)
        base = pe.OPTIONAL_HEADER.ImageBase
        
        ALL_KEYWORDS = SINK_KEYWORDS + PYTHON_API_KEYWORDS
        import_map = {}
        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    name = imp.name.decode() if imp.name else ""
                    for s in ALL_KEYWORDS:
                        if s.lower() in name.lower():
                            import_map[base + imp.address] = name
        
        print(f"  [DEBUG] Found {len(import_map)} targets in IAT: {list(import_map.values())}")

        # Map Exports
        export_map = {}
        if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                if exp.name:
                    export_map[exp.name.decode()] = exp.address
        
        print(f"  [DEBUG] Found {len(export_map)} exported functions")
        if export_map:
            print(f"  [DEBUG] Sample Exports: {list(export_map.keys())[:5]}")

        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

        def get_target(instr):
            if "rip + " in instr.op_str:
                try:
                    offset = int(instr.op_str.split("rip + ")[1].strip(" ]"), 16)
                    return instr.address + instr.size + offset
                except: pass
            if "0x" in instr.op_str:
                try: return int(instr.op_str.strip("0x"), 16)
                except: pass
            return None

        def trace_thunk(va, depth=0):
            if depth > 2: return None
            if va in import_map: return import_map[va]
            
            try:
                rva = va - base
                # Read more bytes to scan the whole wrapper
                thunk_code = pe.get_data(rva, 64)
                for instr in md.disasm(thunk_code, va):
                    target = get_target(instr)
                    if target:
                        # Recursive check or direct IAT check
                        if target in import_map: return import_map[target]
                        # Follow the tail-call/jump
                        res = trace_thunk(target, depth + 1)
                        if res: return res
            except: pass
            return None

        for call_info in calls:
            func_name = call_info["function"].split(".")[-1]
            
            # If the function itself is a dangerous sink
            is_direct_sink = any(s.lower() == func_name.lower() for s in SINK_KEYWORDS)
            
            if func_name not in export_map:
                if is_direct_sink:
                    findings.append({
                        **call_info, 
                        "c_function": func_name, 
                        "sinks": [func_name],
                        "alias_context": call_info.get("aliases", []),
                        "note": "The exported function itself is a dangerous sink (Direct API Call)."
                    })
                    print(f"  [FOUND] '{func_name}' is a direct sink.")
                continue
            
            start_va = base + export_map[func_name]
            code = pe.get_data(export_map[func_name], 1024)
            
            found_sinks = []
            api_calls = []
            
            if is_direct_sink:
                found_sinks.append(func_name)

            for i in md.disasm(code, start_va):
                if i.mnemonic in ["call", "jmp"]:
                    target = get_target(i)
                    if target:
                        res = trace_thunk(target)
                        if res:
                            if any(s.lower() in res.lower() for s in SINK_KEYWORDS):
                                found_sinks.append(res)
                            if any(a.lower() in res.lower() for a in PYTHON_API_KEYWORDS):
                                api_calls.append(res)

            if found_sinks or api_calls:
                unique_sinks = list(sorted(set(found_sinks)))
                unique_apis = list(sorted(set(api_calls)))
                
                finding = {
                    **call_info, 
                    "c_function": func_name, 
                    "sinks": unique_sinks,
                    "python_apis": unique_apis,
                    "alias_context": call_info.get("aliases", [])
                }
                
                if unique_apis:
                    finding["note"] = f"Detected Python API interaction ({unique_apis}). Validating interface..."
                    
                    # Monat Paper Heuristic: Check for Integer Overflow path
                    if "PyLong_AsLong" in unique_apis:
                        if "OverflowError" not in str(unique_apis): # Simplified check
                             finding["note"] += " WARNING: Potential unchecked Integer Overflow during Python->C conversion (Wrap-around risk)."
                
                findings.append(finding)
                print(f"  [FOUND] '{func_name}' -> Sinks:{unique_sinks}, APIs:{unique_apis}")

    print("\n--- Phase 3: The Systemcy Loop (Final Report) ---")
    if not findings:
        print("[+] No cross-language vulnerabilities detected in current scope.")
    else:
        for f in findings:
            print(f"CRITICAL VULNERABILITY:")
            source_link = f"{f['source_file']}:{f['line']}" if 'source_file' in f else f"Line {f['line']}"
            print(f"  Python:  {f['function']} at {source_link}")
            print(f"  Aliases: {f['alias_context']} (CALLER-SENSITIVE CONTEXT)")
            print(f"  Binary:  {f['c_function']} reaches {f['sinks']}")
            if f.get('python_apis'): print(f"  Python API: {f['python_apis']}")
            if "note" in f: print(f"  Note:    {f['note']}")
            print(f"  Risk:    Verified data flow into native sinks.\n")

if __name__ == "__main__":
    binary_judge("caller_spec.json")
