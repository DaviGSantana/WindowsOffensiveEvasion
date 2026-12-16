#include <Windows.h>
#include <winternl.h>
#include <iostream>
#include <string>

typedef CLIENT_ID* PCLIENT_ID;

typedef NTSTATUS(NTAPI* NtOpenProcess_t)(
    PHANDLE            ProcessHandle,     // out: receives the process handle
    ACCESS_MASK        DesiredAccess,     // in:  access rights requested
    POBJECT_ATTRIBUTES ObjectAttributes, // in:  NT object descriptor
    PCLIENT_ID         ClientId          // in:  identifies target process
    );

static void PrintNtStatus(const char* label, NTSTATUS status) {
    printf("[%s] NTSTATUS: 0x%08X %s\n",
        label, (unsigned int)status,
        NT_SUCCESS(status) ? "(SUCCESS)" : "(FAILED)");
}

static void Demo_WinAPI_OpenProcess(DWORD targetPID) {
    printf("\n=== Method 1: Win32 OpenProcess ===\n");
    printf("[i] Calling OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, %lu)\n", targetPID);

    // Standard Win32 call, kernel32.dll wraps NtOpenProcess
    HANDLE hProcess = OpenProcess(
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,  // access mask (Win32 constants)
        FALSE,                                         // do not inherit handle
        targetPID                                      // target PID
    );

    if (hProcess == NULL) {
        printf("[!] OpenProcess failed. GetLastError: %lu\n", GetLastError());
    }
    else {
        printf("[+] OpenProcess succeeded. Handle: %p\n", hProcess);
        CloseHandle(hProcess);
    }

    printf("[i] Import table entry: kernel32.dll!OpenProcess\n");
    printf("[i] EDR hook location: ntdll!NtOpenProcess (patched JMP trampoline)\n");
    printf("[i] Layers: OpenProcess (kernel32.dll) -> ntdll stub (HOOK) -> syscall -> kernel\n");
}


static void Demo_NativeAPI_NtOpenProcess(DWORD targetPID) {
    printf("\n=== Method 2: Native NtOpenProcess (runtime resolved) ===\n");

    // Resolve NtOpenProcess from ntdll at runtime
    // GetProcAddress does NOT add an import table entry
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) {
        printf("[!] GetModuleHandle(ntdll.dll) failed.\n");
        return;
    }

    NtOpenProcess_t pNtOpenProcess =
        (NtOpenProcess_t)GetProcAddress(hNtdll, "NtOpenProcess");

    if (!pNtOpenProcess) {
        printf("[!] GetProcAddress(NtOpenProcess) failed.\n");
        return;
    }

    printf("[+] NtOpenProcess resolved at: %p\n", (void*)pNtOpenProcess);

    OBJECT_ATTRIBUTES objAttr;
    InitializeObjectAttributes(
        &objAttr,   // structure to initialize
        NULL,       // no object name (we use CLIENT_ID instead)
        0,          // no special attributes
        NULL,       // no root directory handle
        NULL        // no security descriptor
    );

    CLIENT_ID clientId;
    clientId.UniqueProcess = (HANDLE)(ULONG_PTR)targetPID;
    clientId.UniqueThread = NULL;

    // Call NtOpenProcess
    HANDLE hProcess = NULL;
    NTSTATUS status = pNtOpenProcess(
        &hProcess,                                         // receives handle
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,       // access mask
        &objAttr,                                          // object attributes
        &clientId                                          // target PID
    );

    PrintNtStatus("NtOpenProcess", status);

    if (NT_SUCCESS(status) && hProcess) {
        printf("[+] NtOpenProcess succeeded. Handle: %p\n", hProcess);
        CloseHandle(hProcess);
    }
    else {
        printf("[!] NtOpenProcess failed.\n");
    }

    printf("[i] Not in import table: resolved at runtime via GetProcAddress\n");
    printf("[i] Layers: NtOpenProcess stub (may be hooked) -> syscall -> kernel\n");
    printf("[i] If ntdll was unhooked: layers = NtOpenProcess stub (CLEAN) -> syscall -> kernel\n");
}

static void ShowParameterComparison() {
    printf("\n=== Parameter Comparison ===\n");
    printf("OpenProcess:\n");
    printf("  HANDLE OpenProcess(\n");
    printf("    DWORD  dwDesiredAccess,  // Win32 access flags e.g. PROCESS_ALL_ACCESS\n");
    printf("    BOOL   bInheritHandle,   // inherit flag\n");
    printf("    DWORD  dwProcessId       // target PID\n");
    printf("  );\n");
    printf("  Returns: HANDLE or NULL (GetLastError for details)\n\n");

    printf("NtOpenProcess:\n");
    printf("  NTSTATUS NtOpenProcess(\n");
    printf("    PHANDLE            ProcessHandle,   // out: receives handle\n");
    printf("    ACCESS_MASK        DesiredAccess,   // NT access mask (same values)\n");
    printf("    POBJECT_ATTRIBUTES ObjectAttributes,// NT object descriptor\n");
    printf("    PCLIENT_ID         ClientId         // {pid, tid} identifier\n");
    printf("  );\n");
    printf("  Returns: NTSTATUS (0x00000000 = STATUS_SUCCESS)\n\n");

    printf("Key structural difference:\n");
    printf("  Win32:  PID as DWORD, simple flags, handle-or-NULL return\n");
    printf("  Native: PID in CLIENT_ID.UniqueProcess, OBJECT_ATTRIBUTES wrapper,\n");
    printf("          NTSTATUS return code, out-parameter for handle\n");
}

int main() {
    // Use current process PID as safe target for demo
    DWORD targetPID = GetCurrentProcessId();
    printf("[i] Target PID: %lu (current process -- safe for demo)\n", targetPID);

    // Method 1 Win32 OpenProcess
    Demo_WinAPI_OpenProcess(targetPID);

    printf("\nPress ENTER to continue...");
    getchar();

    // Method 2 Native NtOpenProcess
    Demo_NativeAPI_NtOpenProcess(targetPID);

    printf("\nPress ENTER to see parameter comparison...");
    getchar();

    // Parameter comparison
    ShowParameterComparison();

    printf("\n[+] Done.\n");
    return 0;
}