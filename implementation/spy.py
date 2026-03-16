import ast
import json
import sys
import os

class TaintAnalyzer(ast.NodeVisitor):
    def __init__(self, source_file="target_script.py"):
        self.tainted_vars = set()
        self.c_lib_names = {} # var_name -> lib_name
        # Aliasing: map of var_name -> object_id
        self.point_to = {} 
        self.object_counter = 0
        self.findings = []
        self.sources = {'input', 'sys.argv'}
        self.source_file = source_file
        self.functions = {} # name -> node

    def visit_FunctionDef(self, node):
        self.functions[node.name] = node
        self.generic_visit(node)

    def _get_new_obj(self):
        self.object_counter += 1
        return f"obj_{self.object_counter}"

    def visit_Assign(self, node):
        is_tainted = False
        rhs_obj = None

        # 1. Check for Taint Source or Inter-procedural Return
        if isinstance(node.value, ast.Call):
            if isinstance(node.value.func, ast.Name) and node.value.func.id in self.sources:
                is_tainted = True
                rhs_obj = self._get_new_obj()
            elif isinstance(node.value.func, ast.Attribute):
                full_name = self._get_attribute_name(node.value.func)
                if any(source in full_name for source in self.sources):
                    is_tainted = True
                    rhs_obj = self._get_new_obj()

        # 2. Check for Alias/Propagation
        if not rhs_obj and isinstance(node.value, ast.Name):
            if node.value.id in self.tainted_vars:
                is_tainted = True
            if node.value.id in self.point_to:
                # Alias creation: x = y
                rhs_obj = self.point_to[node.value.id]

        # 3. Track C library loading and function metadata (argtypes/restype)
        if isinstance(node.value, ast.Call):
            if isinstance(node.value.func, ast.Attribute) and node.value.func.attr in ['CDLL', 'WinDLL']:
                lib_filename = ""
                if node.value.args and isinstance(node.value.args[0], ast.Constant):
                    lib_filename = node.value.args[0].value
                elif node.value.args and isinstance(node.value.args[0], ast.Str): # Python < 3.8
                    lib_filename = node.value.args[0].s
                
                # Cleanup filename (e.g., "./vulnerable_lib.dll" -> "vulnerable_lib")
                if lib_filename:
                    name_base = os.path.splitext(os.path.basename(lib_filename))[0]
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            self.c_lib_names[target.id] = name_base
        
        # Track: lib.func.argtypes = [ctypes.c_int, ...]
        if isinstance(node.targets[0], ast.Attribute):
            target_attr = node.targets[0]
            if target_attr.attr in ['argtypes', 'restype']:
                # Simplified: just marking that this function has a spec
                pass
        
        # Support for: kernel32 = ctypes.windll.kernel32
        if isinstance(node.value, ast.Attribute) and isinstance(node.value.value, ast.Attribute):
            if node.value.value.attr == 'windll':
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self.c_lib_names[target.id] = node.value.attr

        # Apply to all targets (e.g., x = y = source)
        for target in node.targets:
            if isinstance(target, ast.Name):
                if is_tainted:
                    self.tainted_vars.add(target.id)
                if rhs_obj:
                    self.point_to[target.id] = rhs_obj
                else:
                    # New static assignment or literal
                    self.point_to[target.id] = self._get_new_obj()

        self.generic_visit(node)

    def visit_Call(self, node):
        func_name = ""
        is_c_call = False

        # Support for inter-procedural flow (simulated)
        if isinstance(node.func, ast.Name) and node.func.id in self.functions:
            # If we call a local function, track if args are tainted
            for i, arg in enumerate(node.args):
                if isinstance(arg, ast.Name) and arg.id in self.tainted_vars:
                    # In a real tool, we'd visit the function body with these args tainted
                    pass

        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and (node.func.value.id in self.c_lib_names or "lib" in node.func.value.id):
                is_c_call = True
                lib_name = self.c_lib_names.get(node.func.value.id, "native_lib")
                func_name = f"{lib_name}.{node.func.attr}"

        if is_c_call:
            tainted_indices = []
            arg_objects = []
            
            for i, arg in enumerate(node.args):
                if isinstance(arg, ast.Name):
                    if arg.id in self.tainted_vars:
                        tainted_indices.append(i)
                    if arg.id in self.point_to:
                        arg_objects.append((i, self.point_to[arg.id]))
                elif isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    # Constants aren't usually 'tainted' unless they are specific payloads
                    pass

            # Find aliases among arguments: (i, j) if obj_i == obj_j
            aliases = []
            for idx1, obj1 in arg_objects:
                for idx2, obj2 in arg_objects:
                    if idx1 < idx2 and obj1 == obj2:
                        aliases.append([idx1, idx2])
            
            if tainted_indices or aliases:
                finding = {
                    "function": func_name,
                    "tainted_args": tainted_indices,
                    "aliases": aliases,
                    "line": node.lineno,
                    "source_file": self.source_file,
                    "mopsa_mode": True
                }
                self.findings.append(finding)
                print(f"[ALERT] Call to '{func_name}' at {self.source_file}:{node.lineno}")
                if tainted_indices: print(f"  Tainted indexes: {tainted_indices}")
                if aliases: print(f"  Aliased arguments: {aliases}")

        self.generic_visit(node)

    def _get_attribute_name(self, node):
        if isinstance(node.value, ast.Name):
            return f"{node.value.id}.{node.attr}"
        return node.attr

def analyze_file(filepath):
    if not os.path.exists(filepath):
        print(f"Error: {filepath} not found")
        return

    with open(filepath, "r") as f:
        tree = ast.parse(f.read())

    analyzer = TaintAnalyzer(source_file=filepath)
    analyzer.visit(tree)

    # Output the Bridge Specification
    with open("caller_spec.json", "w") as f:
        json.dump(analyzer.findings, f, indent=2)
    
    print("\n[SUCCESS] Generated 'caller_spec.json'")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python spy.py <target_script.py>")
        sys.exit(1)
    analyze_file(sys.argv[1])
