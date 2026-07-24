import os
import datetime

def generate_html_report(findings, output_path=None):
    if not output_path or output_path == "AUTO_REPORT":
        output_path = "report.html"
        
    mermaid_code = [
        "graph TD", 
        "classDef python fill:#f9f0ff,stroke:#8e24aa,stroke-width:2px,color:#000,rx:5px,ry:5px;", 
        "classDef native fill:#e0f7fa,stroke:#00838f,stroke-width:2px,color:#000,rx:5px,ry:5px;", 
        "classDef sink fill:#ffebee,stroke:#c62828,stroke-width:2px,color:#000,rx:5px,ry:5px;"
    ]
    
    if not findings:
        mermaid_code.append('empty["No Vulnerabilities Detected"]:::python')
    else:
        for idx, f in enumerate(findings):
            py_node = f"py_{idx}"
            py_label = f"{f.get('function')} (Line {f.get('line', '?')})"
            mermaid_code.append(f'{py_node}["Python Call\\n{py_label}"]:::python')
            
            c_node = f"c_{idx}"
            mermaid_code.append(f'{c_node}["Native Export\\n{f.get("c_function")}"]:::native')
            
            # Link Python -> Native
            mermaid_code.append(f'{py_node} -->|Tainted FFI Argument| {c_node}')
            
            # Native -> Sinks
            for s_idx, sink in enumerate(f.get("sinks", [])):
                sink_node = f"sink_{idx}_{s_idx}"
                # Cleanup sink string for display
                clean_sink = sink.replace(" (TAINTED/CONTROLLED ARG)", "").replace(" (Likely Safe)", "")
                
                # Append risk directly to the sink node
                node_text = f"Vulnerable Sink\\n{clean_sink}"
                if 'assigned_risk' in f:
                    # Make string HTML friendly for mermaid
                    short_risk = f['assigned_risk'].split('.')[1].strip() if '.' in f['assigned_risk'] else f['assigned_risk']
                    if 'potential' in short_risk or 'risk' in short_risk.lower():
                        node_text += f"<br/><i>⚠️ {short_risk}</i>"

                mermaid_code.append(f'{sink_node}["{node_text}"]:::sink')
                
                edge_label = "|Data Flow Confirmed|" if "TAINTED" in sink else "|Flow Reaches|"
                mermaid_code.append(f'{c_node} -->{edge_label} {sink_node}')

    mermaid_str = "\n".join(mermaid_code)

    arch_mermaid = """
    graph TD
        classDef comp fill:#f3e5f5,stroke:#8e24aa,stroke-width:2px,rx:5px,ry:5px;
        classDef var fill:#fff8e1,stroke:#fbc02d,stroke-width:2px,rx:5px,ry:5px;
        classDef ext fill:#e3f2fd,stroke:#1976d2,stroke-width:2px,rx:5px,ry:5px;

        Target["Target Python Script<br/>(e.g., target_script.py)"]:::var --> Spy
        
        subgraph CTaintAnalysis Engine Phase 1 & 2
            Spy["spy.py<br/>(Python AST Static Analyzer)"]:::comp -->|Extracts FFI Calls| Spec
            Spec["caller_spec.json<br/>(Cross-Language Bridge Protocol)"]:::var --> Judge
            Judge["binary_judge.py<br/>(Multi-Target Binary Analyzer)"]:::comp
        end
        
        NativeBin["Native Binaries<br/>(.dll / System32)"]:::ext --> Judge
        
        subgraph Reverse Engineering Backend
            Judge -->|Parses IAT/EAT| PE["pefile<br/>(PE Formats)"]:::ext
            Judge -->|Taint Flow Over ASM| Cap["capstone<br/>(x86_64 Disassembler)"]:::ext
        end
        
        Judge -->|Outputs| Report["reporter.py<br/>(Final Vulnerability Visualizer)"]:::comp
    """

    conceptual_mermaid = """
    flowchart TD
        classDef comp fill:#f3e5f5,stroke:#8e24aa,stroke-width:2px,rx:5px,ry:5px;
        classDef var fill:#fff8e1,stroke:#fbc02d,stroke-width:2px,rx:5px,ry:5px;
        classDef mem fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px,rx:5px,ry:5px;
        classDef err fill:#ffebee,stroke:#c62828,stroke-width:2px,rx:5px,ry:5px;
        
        Source["📝 Vulnerable C Code Source<br/><code>void process_data(char *input) {<br/>&nbsp;&nbsp;char buf[128];<br/>&nbsp;&nbsp;strcpy(buf, input); // Overflow Risk<br/>}</code>"]:::var
        Compiler["⚙️ Compiler (GCC/MSVC)"]:::comp
        DLL["📀 Compiled Binary (.dll / .so)<br/>Exports: process_data"]:::comp
        
        Source --> Compiler --> DLL
        
        subgraph Execution Memory Model
            direction TB
            PyMem["🐍 Python VM Memory<br/>ctypes string (e.g. 500 bytes of data)"]:::mem
            FFI["🌉 FFI / Language Boundary (ctypes)"]:::comp
            NativeMem["⚡ Native Stack Memory<br/><code>buf [128 bytes limit]</code>"]:::mem
            Crash["💥 Memory Corruption!<br/>Control hijacking or crash"]:::err
            
            PyMem -->|Raw Pointer Passed| FFI
            FFI -->|Direct Execution| NativeMem
            NativeMem -.->|strcpy dumps 500 bytes<br/>into a 128 byte slot| Crash
        end
        
        DLL --> FFI
    """

    html_template = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>CTaint Flow Analysis Report</title>
    <script type="module">
      import mermaid from 'https://cdn.jsdelivr.net/npm/mermaid@10/dist/mermaid.esm.min.mjs';
      mermaid.initialize({{ startOnLoad: true, theme: 'default' }});
    </script>
    <style>
        body {{ font-family: 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; margin: 0; padding: 40px; background: #f3f4f6; color: #1f2937; }}
        .header {{ text-align: center; margin-bottom: 30px; }}
        h2 {{ margin-bottom: 5px; color: #111827; font-size: 2em; }}
        h3 {{ color: #4b5563; font-size: 1.5em; text-align: center; margin-top: 40px; border-bottom: 2px solid #e5e7eb; padding-bottom: 10px; }}
        p {{ color: #4b5563; font-size: 1.1em; }}
        .container {{ max-width: 900px; margin: 0 auto; background: white; padding: 40px; border-radius: 12px; box-shadow: 0 10px 25px rgba(0,0,0,0.05); border: 1px solid #e5e7eb; }}
        .mermaid {{ text-align: center; margin-top: 20px; }}
        code {{ background: #f4f4f5; padding: 2px 4px; border-radius: 4px; color: #d946ef; font-weight: bold; font-family: Consolas, monospace; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h2>CTaint Cross-Language Taint Flow</h2>
            <p>Visualizing caller-sensitive vulnerability paths from Python FFI to Native Binaries</p>
        </div>
        
        <h3>1. The Concept (How FFI Memory Bugs Happen)</h3>
        <div class="mermaid">
{conceptual_mermaid}
        </div>

        <h3>2. Engine Architecture (How CTaint Analyzes It)</h3>
        <div class="mermaid">
{arch_mermaid}
        </div>
        
        <h3>3. Analysis Results </h3>
        <div class="mermaid">
{mermaid_str}
        </div>
    </div>
</body>
</html>
"""
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html_template)
    
    return os.path.abspath(output_path)
