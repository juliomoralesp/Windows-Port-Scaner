#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "psapi.lib")

// Function to get process name from PID
void GetProcessName(DWORD pid, char* name, size_t size) {
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (hProcess) {
        if (GetModuleFileNameEx(hProcess, NULL, name, size)) {
            // Extract just the filename and copy safely into `name`
            char* filename = strrchr(name, '\\');
            if (filename) {
                // move the filename part to the start of the buffer (safe)
                size_t fnlen = strlen(filename + 1);
                if (fnlen + 1 <= size) {
                    memmove(name, filename + 1, fnlen + 1);
                } else if (size > 0) {
                    // Truncate safely
                    memcpy(name, filename + 1, size - 1);
                    name[size - 1] = '\0';
                }
            }
        } else {
            snprintf(name, size, "%s", "Unknown");
        }
        CloseHandle(hProcess);
    } else {
        snprintf(name, size, "%s", "System/Idle");
    }
}

// Print TCP table
// JSON helper: print an escaped JSON string (to stdout)
static void print_json_escaped(const char* s) {
    if (!s) { printf("null"); return; }
    putchar('"');
    for (const unsigned char* p = (const unsigned char*)s; *p; ++p) {
        switch (*p) {
            case '"': printf("\\\""); break;
            case '\\': printf("\\\\"); break;
            case '\b': printf("\\b"); break;
            case '\f': printf("\\f"); break;
            case '\n': printf("\\n"); break;
            case '\r': printf("\\r"); break;
            case '\t': printf("\\t"); break;
            default:
                if (*p < 0x20) {
                    printf("\\u%04x", *p);
                } else {
                    putchar(*p);
                }
        }
    }
    putchar('"');
}

// Print TCP table
void PrintTcpTable(int asJson, int* firstJson) {
    ULONG size = 0;
    PMIB_TCPTABLE_OWNER_PID table;
    
    GetExtendedTcpTable(NULL, &size, TRUE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    table = (PMIB_TCPTABLE_OWNER_PID)malloc(size);
    if (table == NULL) {
        fprintf(stderr, "GetExtendedTcpTable: failed to allocate %lu bytes\n", size);
        return;
    }

    DWORD ret = GetExtendedTcpTable(table, &size, TRUE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (ret == NO_ERROR) {
        if (!asJson) {
            printf("\n=== Active TCP Connections ===\n");
            printf("%-15s %-25s %-10s %-12s %s\n", "Local Address", "Remote Address", "State", "PID", "Process");
            printf("%-15s %-25s %-10s %-12s %s\n", "-------------", "-----------------------", "-----", "----", "-------");
        }
        
        for (DWORD i = 0; i < table->dwNumEntries; i++) {
            char local[64], remote[64];
            struct in_addr addr;
            
            addr.S_un.S_addr = table->table[i].dwLocalAddr;
            if (inet_ntop(AF_INET, &addr, local, sizeof(local)) == NULL) {
                snprintf(local, sizeof(local), "%s", "0.0.0.0");
            }
            {
                size_t used = strlen(local);
                if (used < sizeof(local)) {
                    snprintf(local + used, sizeof(local) - used, ":%d", ntohs((u_short)table->table[i].dwLocalPort));
                }
            }
            
            addr.S_un.S_addr = table->table[i].dwRemoteAddr;
            if (inet_ntop(AF_INET, &addr, remote, sizeof(remote)) == NULL) {
                snprintf(remote, sizeof(remote), "%s", "0.0.0.0");
            }
            {
                size_t used = strlen(remote);
                if (used < sizeof(remote)) {
                    snprintf(remote + used, sizeof(remote) - used, ":%d", ntohs((u_short)table->table[i].dwRemotePort));
                }
            }
            
            const char* state = "UNKNOWN";
            switch (table->table[i].dwState) {
                case MIB_TCP_STATE_CLOSED:     state = "CLOSED"; break;
                case MIB_TCP_STATE_LISTEN:     state = "LISTEN"; break;
                case MIB_TCP_STATE_SYN_SENT:   state = "SYN-SENT"; break;
                case MIB_TCP_STATE_SYN_RCVD:   state = "SYN-RECV"; break;
                case MIB_TCP_STATE_ESTAB:      state = "ESTABLISHED"; break;
                case MIB_TCP_STATE_FIN_WAIT1:  state = "FIN-WAIT-1"; break;
                case MIB_TCP_STATE_FIN_WAIT2:  state = "FIN-WAIT-2"; break;
                case MIB_TCP_STATE_CLOSE_WAIT: state = "CLOSE-WAIT"; break;
                case MIB_TCP_STATE_CLOSING:    state = "CLOSING"; break;
                case MIB_TCP_STATE_LAST_ACK:   state = "LAST-ACK"; break;
                case MIB_TCP_STATE_TIME_WAIT:  state = "TIME-WAIT"; break;
                case MIB_TCP_STATE_DELETE_TCB: state = "DELETE-TCB"; break;
            }
            
            char procName[256] = {0};
            GetProcessName(table->table[i].dwOwningPid, procName, sizeof(procName));
            
            if (asJson) {
                if (!*firstJson) printf(",\n");
                else *firstJson = 0;

                printf("  {");
                printf("\"protocol\":\"TCP\",");
                printf("\"local\":"); print_json_escaped(local); printf(",");
                printf("\"remote\":"); print_json_escaped(remote); printf(",");
                printf("\"state\":"); print_json_escaped(state); printf(",");
                printf("\"pid\":%lu,", table->table[i].dwOwningPid);
                printf("\"process\":"); print_json_escaped(procName);
                printf(" }");
            } else {
                printf("%-15s %-25s %-10s %-12lu %s\n",
                       local, remote, state, table->table[i].dwOwningPid, procName);
            }
        }
    } else {
        fprintf(stderr, "GetExtendedTcpTable failed: error=%lu\n", ret);
    }
    free(table);
}

// Print UDP table (listening ports only)
void PrintUdpTable(int asJson, int* firstJson) {
    ULONG size = 0;
    PMIB_UDPTABLE_OWNER_PID table;
    
    GetExtendedUdpTable(NULL, &size, TRUE, AF_INET, UDP_TABLE_OWNER_PID, 0);
    table = (PMIB_UDPTABLE_OWNER_PID)malloc(size);
    if (table == NULL) {
        fprintf(stderr, "GetExtendedUdpTable: failed to allocate %lu bytes\n", size);
        return;
    }

    DWORD ret = GetExtendedUdpTable(table, &size, TRUE, AF_INET, UDP_TABLE_OWNER_PID, 0);
    if (ret == NO_ERROR) {
        if (!asJson) {
            printf("\n=== Active UDP Listening Ports ===\n");
            printf("%-20s %-12s %s\n", "Local Address", "PID", "Process");
            printf("%-20s %-12s %s\n", "-------------", "----", "-------");
        }
        
        for (DWORD i = 0; i < table->dwNumEntries; i++) {
            char local[64];
            struct in_addr addr;
            
            addr.S_un.S_addr = table->table[i].dwLocalAddr;
            if (inet_ntop(AF_INET, &addr, local, sizeof(local)) == NULL) {
                snprintf(local, sizeof(local), "%s", "0.0.0.0");
            }
            {
                size_t used = strlen(local);
                if (used < sizeof(local)) {
                    snprintf(local + used, sizeof(local) - used, ":%d", ntohs((u_short)table->table[i].dwLocalPort));
                }
            }
            
            char procName[256] = {0};
            GetProcessName(table->table[i].dwOwningPid, procName, sizeof(procName));
            
            if (asJson) {
                if (!*firstJson) printf(",\n");
                else *firstJson = 0;

                printf("  {");
                printf("\"protocol\":\"UDP\",");
                printf("\"local\":"); print_json_escaped(local); printf(",");
                /* UDP has no remote entry in this table (listening only) */
                printf("\"remote\":null,");
                printf("\"state\":null,");
                printf("\"pid\":%lu,", table->table[i].dwOwningPid);
                printf("\"process\":"); print_json_escaped(procName);
                printf(" }");
            } else {
                printf("%-20s %-12lu %s\n", local, table->table[i].dwOwningPid, procName);
            }
        }
    } else {
        fprintf(stderr, "GetExtendedUdpTable failed: error=%lu\n", ret);
    }
    free(table);
}

int main(int argc, char* argv[]) {
    WSADATA wsa;
    int asJson = 0;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-j") == 0 || strcmp(argv[i], "--json") == 0) {
            asJson = 1;
        }
    }
    if (WSAStartup(MAKEWORD(2,2), &wsa) != 0) {
        printf("WSAStartup failed\n");
        return 1;
    }
    
    if (!asJson) {
        printf("Active Network Ports and Owning Processes (Windows)\n");
        printf("==================================================\n");
    }

    if (asJson) {
        printf("[\n");
        int firstJson = 1;
        PrintTcpTable(1, &firstJson);
        PrintUdpTable(1, &firstJson);
        printf("\n]\n");
    } else {
        int notjson = 0;
        PrintTcpTable(0, &notjson);
        PrintUdpTable(0, &notjson);
    }
    
    WSACleanup();
    printf("\nScan complete.");
    return 0;
}