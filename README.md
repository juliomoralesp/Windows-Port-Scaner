# Windows Port Scanner (port_scaner.c)

This small program enumerates active TCP and UDP ports on a Windows machine and prints the owning PID and (if accessible) the process name.

⚠️ This is a Windows-only program — it uses Win32 APIs (Winsock2, IP Helper API, PSAPI). You must compile and run it on Windows.

## Build (recommended)

### MSVC (Visual Studio / Build Tools — recommended)
- Install Visual Studio or the "Build Tools for Visual Studio" with the "Desktop development with C++" workload.
- Use the Developer Command Prompt or run `vcvarsall.bat` before compiling.

Example (Developer Command Prompt / PowerShell after vcvarsall):

```powershell
cl /nologo /W3 /EHsc "port_scaner.c"
```

The program will compile to `port_scaner.exe`.

### MinGW / GCC (MSYS2/MinGW-w64)
- Install MSYS2 and the MinGW-w64 toolchain or another MinGW distribution and ensure `gcc` is on your PATH.

Example (PowerShell after adding MinGW bin to PATH):

```powershell
gcc -Wall -Wextra -O2 -o port_scaner.exe port_scaner.c -lws2_32 -liphlpapi -lpsapi
```

## Run
- Run `port_scaner.exe` from an elevated prompt (Administrator) to see process names for system-owned ports.

### JSON output
You can request JSON output (machine-friendly) using the `-j` or `--json` flag. The JSON is an array of objects where each entry includes a new `protocol` field with value `"TCP"` or `"UDP"`.

Example (write JSON to file and show first lines):

```powershell
.\port_scaner.exe --json > ports.json
Get-Content ports.json -TotalCount 20
```

Sample JSON object fields:
- protocol: "TCP" or "UDP"
- local: local IP:port (string)
- remote: remote IP:port (string) or null for UDP listening entries
- state: TCP state (string) or null for UDP entries
- pid: owning PID (number)
- process: process name (string)

## Notes & Debugging
- If compilation fails, make sure you have the correct Windows SDK installed (for `GetExtendedTcpTable`, `inet_ntop`, etc.).
- If `GetModuleFileNameEx` fails to access the process name for certain PIDs, that is expected due to permissions; run as Administrator to see more results.
- The code includes extra runtime checks; if allocation or API calls fail, helpful error messages will be printed to stderr.

### Debug / fixes made

- Re-ordered headers (winsock2/ws2tcpip before windows.h) to avoid winsock.h/winsock2.h symbol collisions.
- Added missing includes (`stdlib.h`, `string.h`).
- Added allocation and API result checks and helpful stderr diagnostics for reliability.
- Guarded inet_ntop output to avoid printing garbage on failure.
- Added a VS Code build task for both MSVC and GCC/MinGW builds.
 - Replaced unsafe C runtime calls (strcpy/strncpy/sprintf) with bounds-checked alternatives (memmove/snprintf) to avoid buffer overruns and MSVC warnings.

If you'd like, I can also:
- Add a launch configuration to run/debug within VS Code, or
- Attempt to compile this file in your environment (I can try now to detect available compilers and run the build).
