import ctypes
import sys

import os

# Load the library (Assuming it would be compiled as vulnerable_lib.so/dll)
# In a real scenario, this would be a path to a real binary.
dll_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "vulnerable_lib.dll")
if not os.path.exists(dll_path):
    dll_path = "./vulnerable_lib.dll"
lib = ctypes.CDLL(dll_path)

def main():
    # Source of Taint
    user_secret = input("Enter command to run: ")
    
    # Real Windows DLL Test Case
    # WinExec is a classic 'Sink' for command injection
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    print(f"Calling kernel32.WinExec with: {user_secret}")
    kernel32.WinExec(user_secret, 1) # TAINTED CALL
    
    # 3. ALIASING SCENARIO (Paper Fig 3)
    user = user_secret
    login_user = user 
    
    # Our custom DLL test
    lib = ctypes.CDLL("./vulnerable_lib.dll")
    lib.process_data(user)
    lib.vulnerable_copy(user_secret) 

if __name__ == "__main__":
    main()
