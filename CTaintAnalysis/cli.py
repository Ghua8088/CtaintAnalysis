import argparse
import sys
import os
from .spy import analyze_file
from .binary_judge import binary_judge
from .reporter import generate_html_report

def main():
    parser = argparse.ArgumentParser(
        description="Ctaint: Cross-Language Taint Analysis for Python/C FFI.",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("target", help="The Python script to analyze.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose mode")
    parser.add_argument("--html", nargs="?", const="report.html", help="Generate an HTML visualization report of the taint flow (e.g., --html)")
    
    args = parser.parse_args()
    
    target_file = args.target
    if not os.path.exists(target_file):
        print(f"[Error] Target file '{target_file}' not found.")
        sys.exit(1)
        
    print("="*60)
    print("      CTAINT ANALYSIS CLI      ")
    print("="*60)
    
    print(f"\n[*] PHASE 1: Analyzing Python script '{target_file}'...")
    # This generates caller_spec.json
    analyze_file(target_file)
    
    print("\n[*] PHASE 2 & 3: Analyzing Native Callees & Correlating Findings...")
    if not os.path.exists("caller_spec.json"):
        print("[!] Phase 1 did not generate caller_spec.json. Aborting.")
        sys.exit(1)
        
    findings = binary_judge("caller_spec.json")
    
    if args.html:
        report_path = generate_html_report(findings, args.html)
        print(f"\n[+] Visualization report generated at: {report_path}")
    
    print("="*60)
    print("      Analysis Pipeline Finished Successfully.      ")
    print("="*60)

if __name__ == "__main__":
    main()
