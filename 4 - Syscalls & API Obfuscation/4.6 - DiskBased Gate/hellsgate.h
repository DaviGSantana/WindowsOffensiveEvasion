#pragma once
#include <windows.h>

typedef LONG NTSTATUS;
#define NT_SUCCESS(s)   ((NTSTATUS)(s) >= 0)
#define STATUS_SUCCESS  0x00000000

typedef NTSTATUS (NTAPI *fnNtAllocateVirtualMemory)(
    HANDLE    ProcessHandle,
    PVOID    *BaseAddress,
    ULONG_PTR ZeroBits,
    PSIZE_T   RegionSize,
    ULONG     AllocationType,
    ULONG     Protect);

typedef NTSTATUS (NTAPI *fnNtProtectVirtualMemory)(
    HANDLE  ProcessHandle,
    PVOID  *BaseAddress,
    PSIZE_T NumberOfBytesToProtect,
    ULONG   NewAccessProtection,
    PULONG  OldAccessProtection);

typedef NTSTATUS (NTAPI *fnNtCreateThreadEx)(
    PHANDLE     ThreadHandle,
    ACCESS_MASK DesiredAccess,
    PVOID       ObjectAttributes,
    HANDLE      ProcessHandle,
    PVOID       StartRoutine,
    PVOID       Argument,
    ULONG       CreateFlags,
    SIZE_T      ZeroBits,
    SIZE_T      StackSize,
    SIZE_T      MaximumStackSize,
    PVOID       AttributeList);

typedef NTSTATUS (NTAPI *fnNtWaitForSingleObject)(
    HANDLE         Handle,
    BOOLEAN        Alertable,
    PLARGE_INTEGER Timeout);

typedef struct _VX_TABLE_ENTRY {
    PVOID   pAddress;    
    DWORD64 dwHash;                            
    WORD    wSystemCall;                  
} VX_TABLE_ENTRY, *PVX_TABLE_ENTRY;

typedef struct _VX_TABLE {
    VX_TABLE_ENTRY NtAllocateVirtualMemory;
    VX_TABLE_ENTRY NtProtectVirtualMemory;
    VX_TABLE_ENTRY NtCreateThreadEx;
    VX_TABLE_ENTRY NtWaitForSingleObject;
} VX_TABLE, *PVX_TABLE;

EXTERN_C VOID     HellsGate(WORD wSystemCall);
EXTERN_C NTSTATUS HellDescent();

DWORD64 djb2(PBYTE str);
PVOID   RvaToPtr(PBYTE pBase, DWORD dwRva);
BOOL    GetVxTableEntry(PVX_TABLE_ENTRY pEntry);
BOOL    InitVxTable(PVX_TABLE pTable);
