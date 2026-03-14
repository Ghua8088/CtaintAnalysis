import os
import subprocess
import sys

def main():
    if len(sys.argv) < 2:
        print("Usage: python systemcy.py <target_script.py>")
        sys.exit(1)
        
    target = sys.argv[1]
    
    print("="*60)
    print(" SYSTEMCY: Cross-Language Taint Analysis Pipeline ")
    print("="*60)

    # Step 1: Python Caller Analysis
    print(f"\n[Phase 1] Analyzing Python Caller (The Spy: {target})...")
    res = subprocess.run([sys.executable, "spy.py", target], capture_output=True, text=True)
    print(res.stdout)
    if res.returncode != 0:
        print(f"Error in Phase 1: {res.stderr}")
        return

    # Step 2: C Callee Analysis & Feedback Loop
    print("\n[Phase 2 & 3] Analyzing Binary Callee & Feedback (The Judge)...")
    res = subprocess.run([sys.executable, "binary_judge.py"], capture_output=True, text=True)
    print(res.stdout)
    if res.returncode != 0:
        print(f"Error in Phase 2/3: {res.stderr}")
        return

    print("="*60)
    print(" Analysis Complete. ")
    print("="*60)

if __name__ == "__main__":
    main()
