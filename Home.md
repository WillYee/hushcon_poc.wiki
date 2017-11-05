# Simple Shellcode Development/Injection on macOS Using Remote Process Symbols
## Background/Problem
Due to the way system libraries are loaded on macOS versus Windows, shellcode development is more difficult to accomplish on macOS thanks to its security features. System libraries such as libSystem are ASLR'd between processes, whereas on Windows, Kernel32.dll is loaded in the same address for all processes. This allows shellcode developers to leverage Kernel32 symbols in their shellcode knowing that the addresses will translate across processes. We will attempt to remedy this on macOS to come back to "feature parity" with Windows in terms of the ability to leverage system library symbols that will translate across processes when used in shellcode.

## Solution
In order to reach "feature parity" with windows we must go through the following steps
1) Find all the loaded libraries in a remote process
2) Find all the MachO headers of the loaded libraries in a remote process
3) Parse all the MachO headers of the loaded libraries in a remote process
4) Find all the remote symbols from remote process libraries
5) Use the remote symbols in shellcode
6) Inject shellcode that use the remote symbols from the remote process
7) Profit.
## Finding All Loaded Libraries in a Remote Process
## Parsing the Remote Library Headers
## Finding the Remote Symbols from Remote Process Libraries
## Using Remote Process Symbols in Shellcode
## Injecting Shellcode That use Remote Process Symbols
## References