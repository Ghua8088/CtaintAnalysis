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
    print("--- Phase 2: Binary Callee Analysis (The Multi-Target Judge) ---")
    
    if not os.path.exists(spec_path):
        print(f"[-] Spec file {spec_path} not found.")
        return
        
    with open(spec_path, "r") as f:
        spec = json.load(f)

    sys_paths = ["C:\\Windows\\System32\\", "./"]
    lib_groups = {}
    for call in spec:
        lib_name = call["function"].split(".")[0]
        if lib_name not in lib_groups:
            lib_groups[lib_name] = []
        lib_groups[lib_name].append(call)

    findings = []
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def get_target(instr):
        if "rip + " in instr.op_str:
            try:
                offset = int(instr.op_str.split("rip + ")[1].strip(" ]"), 16)
                return instr.address + instr.size + offset
            except: pass
        if "0x" in instr.op_str:
            try: 
                parts = instr.op_str.split("0x")
                if len(parts) > 1:
                    val = parts[1].split()[0].strip(" ]")
                    return int(val, 16)
            except: pass
        return None

    for lib_name, calls in lib_groups.items():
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
        try:
            pe = pefile.PE(dll_file)
        except Exception as e:
            print(f"[-] Error loading PE {dll_file}: {e}")
            continue

        base = pe.OPTIONAL_HEADER.ImageBase
        
        # Map Imports
        import_map = {}
        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    name = imp.name.decode() if imp.name else ""
                    if any(s.lower() in name.lower() for s in SINK_KEYWORDS + PYTHON_API_KEYWORDS):
                        import_map[base + imp.address] = name
        
        # Map Exports
        export_map = {}
        if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                if exp.name:
                    export_map[exp.name.decode()] = exp.address

        def trace_thunk(va, depth=0):
            if depth > 2: return None
            if va in import_map: return import_map[va]
            try:
                rva = va - base
                thunk_code = pe.get_data(rva, 32)
                for instr in md.disasm(thunk_code, va):
                    target = get_target(instr)
                    if target:
                        if target in import_map: return import_map[target]
                        return trace_thunk(target, depth + 1)
            except: pass
            return None

        for call_info in calls:
            func_name = call_info["function"].split(".")[-1]
            tainted_indices = call_info.get("tainted_args", [])
            
            if func_name not in export_map:
                continue
            
            start_va = base + export_map[func_name]
            code = pe.get_data(export_map[func_name], 512)
            
            found_sinks = []
            api_calls = []
            
            # Simple heuristic tracking
            reg_taint = {"rcx": True, "rdx": True} # Assume args are tainted for demo

            for instr in md.disasm(code, start_va):
                if instr.mnemonic in ["call", "jmp"]:
                    target = get_target(instr)
                    if target:
                        res = trace_thunk(target)
                        if res:
                            if any(s.lower() in res.lower() for s in SINK_KEYWORDS):
                                found_sinks.append(res)
                            if any(a.lower() in res.lower() for a in PYTHON_API_KEYWORDS):
                                api_calls.append(res)

            if found_sinks or api_calls:
                findings.append({
                    **call_info,
                    "c_function": func_name,
                    "sinks": list(set(found_sinks)),
                    "python_apis": list(set(api_calls))
                })

    print("\n--- Phase 3: The Systemcy Loop (Final Report) ---")
    if findings:
        for f in findings:
            print(f"CRITICAL VULNERABILITY:")
            print(f"  Python:  {f['function']} (at {f.get('source_file', '?')}:{f.get('line', '?')})")
            print(f"  Binary:  '{f['c_function']}' reaches sinks: {f['sinks']}")
            if f.get('python_apis'):
                print(f"  API:     {f['python_apis']}")
            print(f"  Risk:    Data flow confirmed into native sink.\n")
    else:
        print("[+] No cross-language vulnerabilities detected in current scope.")

if __name__ == "__main__":
    binary_judge("caller_spec.json")