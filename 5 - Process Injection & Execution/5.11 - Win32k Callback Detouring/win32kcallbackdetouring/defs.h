#pragma once

#include <windows.h>
//#include "structs.h"

// structs

typedef struct _LSA_UNICODE_STRING {
	USHORT Length;
	USHORT MaximumLength;
	PWSTR  Buffer;
} LSA_UNICODE_STRING, * PLSA_UNICODE_STRING, UNICODE_STRING, * PUNICODE_STRING, * PUNICODE_STR;

typedef struct _PEB_LDR_DATA {
	ULONG                   Length;
	ULONG                   Initialized;
	PVOID                   SsHandle;
	LIST_ENTRY              InLoadOrderModuleList;
	LIST_ENTRY              InMemoryOrderModuleList;
	LIST_ENTRY              InInitializationOrderModuleList;
} PEB_LDR_DATA, * PPEB_LDR_DATA;

typedef struct _PEB {
	BOOLEAN                 InheritedAddressSpace;
	BOOLEAN                 ReadImageFileExecOptions;
	BOOLEAN                 BeingDebugged;
	BOOLEAN                 Spare;
	HANDLE                  Mutant;
	PVOID                   ImageBase;
	PPEB_LDR_DATA           LoaderData;
	PVOID                   ProcessParameters;
	PVOID                   SubSystemData;
	PVOID                   ProcessHeap;
	PVOID                   FastPebLock;
	PVOID                   FastPebLockRoutine;
	PVOID                   FastPebUnlockRoutine;
	ULONG                   EnvironmentUpdateCount;
	PVOID* KernelCallbackTable;
	PVOID                   EventLogSection;
	PVOID                   EventLog;
	PVOID                   FreeList;
	ULONG                   TlsExpansionCounter;
	PVOID                   TlsBitmap;
	ULONG                   TlsBitmapBits[0x2];
	PVOID                   ReadOnlySharedMemoryBase;
	PVOID                   ReadOnlySharedMemoryHeap;
	PVOID* ReadOnlyStaticServerData;
	PVOID                   AnsiCodePageData;
	PVOID                   OemCodePageData;
	PVOID                   UnicodeCaseTableData;
	ULONG                   NumberOfProcessors;
	ULONG                   NtGlobalFlag;
	BYTE                    Spare2[0x4];
	LARGE_INTEGER           CriticalSectionTimeout;
	ULONG                   HeapSegmentReserve;
	ULONG                   HeapSegmentCommit;
	ULONG                   HeapDeCommitTotalFreeThreshold;
	ULONG                   HeapDeCommitFreeBlockThreshold;
	ULONG                   NumberOfHeaps;
	ULONG                   MaximumNumberOfHeaps;
	PVOID** ProcessHeaps;
	PVOID                   GdiSharedHandleTable;
	PVOID                   ProcessStarterHelper;
	PVOID                   GdiDCAttributeList;
	PVOID                   LoaderLock;
	ULONG                   OSMajorVersion;
	ULONG                   OSMinorVersion;
	ULONG                   OSBuildNumber;
	ULONG                   OSPlatformId;
	ULONG                   ImageSubSystem;
	ULONG                   ImageSubSystemMajorVersion;
	ULONG                   ImageSubSystemMinorVersion;
	ULONG                   GdiHandleBuffer[0x22];
	ULONG                   PostProcessInitRoutine;
	ULONG                   TlsExpansionBitmap;
	BYTE                    TlsExpansionBitmapBits[0x80];
	ULONG                   SessionId;
} PEB, * PPEB;

typedef struct __CLIENT_ID {
	HANDLE UniqueProcess;
	HANDLE UniqueThread;
} CLIENT_ID, * PCLIENT_ID;

typedef struct _OBJECT_ATTRIBUTES {
	ULONG           Length;
	HANDLE          RootDirectory;
	PUNICODE_STRING ObjectName;
	ULONG           Attributes;
	PVOID           SecurityDescriptor;
	PVOID           SecurityQualityOfService;
} OBJECT_ATTRIBUTES, * POBJECT_ATTRIBUTES;


#define InitializeObjectAttributes(p, n, a, r, s) { \
    (p)->Length = sizeof(OBJECT_ATTRIBUTES);        \
    (p)->RootDirectory = r;                         \
    (p)->Attributes = a;                            \
    (p)->ObjectName = n;                            \
    (p)->SecurityDescriptor = s;                    \
    (p)->SecurityQualityOfService = NULL;           \
}

typedef struct _SYSTEM_PROCESS_INFO {
	ULONG NextEntryOffset;
	ULONG NumberOfThreads;
	LARGE_INTEGER Reserved[3];
	LARGE_INTEGER CreateTime;
	LARGE_INTEGER UserTime;
	LARGE_INTEGER KernelTime;
	UNICODE_STRING ImageName;
	LONG BasePriority;
	HANDLE UniqueProcessId;
	HANDLE InheritedFromUniqueProcessId;
} SYSTEM_PROCESS_INFO, * PSYSTEM_PROCESS_INFO;



typedef struct _KERNELCALLBACKTABLE_T {
	ULONG_PTR __fnCOPYDATA;
	ULONG_PTR __fnCOPYGLOBALDATA;
	ULONG_PTR __fnDWORD;
	ULONG_PTR __fnNCDESTROY;
	ULONG_PTR __fnDWORDOPTINLPMSG;
	ULONG_PTR __fnINOUTDRAG;
	ULONG_PTR __fnGETTEXTLENGTHS;
	ULONG_PTR __fnINCNTOUTSTRING;
	ULONG_PTR __fnPOUTLPINT;
	ULONG_PTR __fnINLPCOMPAREITEMSTRUCT;
	ULONG_PTR __fnINLPCREATESTRUCT;
	ULONG_PTR __fnINLPDELETEITEMSTRUCT;
	ULONG_PTR __fnINLPDRAWITEMSTRUCT;
	ULONG_PTR __fnPOPTINLPUINT;
	ULONG_PTR __fnPOPTINLPUINT2;
	ULONG_PTR __fnINLPMDICREATESTRUCT;
	ULONG_PTR __fnINOUTLPMEASUREITEMSTRUCT;
	ULONG_PTR __fnINLPWINDOWPOS;
	ULONG_PTR __fnINOUTLPPOINT5;
	ULONG_PTR __fnINOUTLPSCROLLINFO;
	ULONG_PTR __fnINOUTLPRECT;
	ULONG_PTR __fnINOUTNCCALCSIZE;
	ULONG_PTR __fnINOUTLPPOINT5_;
	ULONG_PTR __fnINPAINTCLIPBRD;
	ULONG_PTR __fnINSIZECLIPBRD;
	ULONG_PTR __fnINDESTROYCLIPBRD;
	ULONG_PTR __fnINSTRING;
	ULONG_PTR __fnINSTRINGNULL;
	ULONG_PTR __fnINDEVICECHANGE;
	ULONG_PTR __fnPOWERBROADCAST;
	ULONG_PTR __fnINLPUAHDRAWMENU;
	ULONG_PTR __fnOPTOUTLPDWORDOPTOUTLPDWORD;
	ULONG_PTR __fnOPTOUTLPDWORDOPTOUTLPDWORD_;
	ULONG_PTR __fnOUTDWORDINDWORD;
	ULONG_PTR __fnOUTLPRECT;
	ULONG_PTR __fnOUTSTRING;
	ULONG_PTR __fnPOPTINLPUINT3;
	ULONG_PTR __fnPOUTLPINT2;
	ULONG_PTR __fnSENTDDEMSG;
	ULONG_PTR __fnINOUTSTYLECHANGE;
	ULONG_PTR __fnHkINDWORD;
	ULONG_PTR __fnHkINLPCBTACTIVATESTRUCT;
	ULONG_PTR __fnHkINLPCBTCREATESTRUCT;
	ULONG_PTR __fnHkINLPDEBUGHOOKSTRUCT;
	ULONG_PTR __fnHkINLPMOUSEHOOKSTRUCTEX;
	ULONG_PTR __fnHkINLPKBDLLHOOKSTRUCT;
	ULONG_PTR __fnHkINLPMSLLHOOKSTRUCT;
	ULONG_PTR __fnHkINLPMSG;
	ULONG_PTR __fnHkINLPRECT;
	ULONG_PTR __fnHkOPTINLPEVENTMSG;
	ULONG_PTR __xxxClientCallDelegateThread;
	ULONG_PTR __ClientCallDummyCallback;
	ULONG_PTR __fnKEYBOARDCORRECTIONCALLOUT;
	ULONG_PTR __fnOUTLPCOMBOBOXINFO;
	ULONG_PTR __fnINLPCOMPAREITEMSTRUCT2;
	ULONG_PTR __xxxClientCallDevCallbackCapture;
	ULONG_PTR __xxxClientCallDitThread;
	ULONG_PTR __xxxClientEnableMMCSS;
	ULONG_PTR __xxxClientUpdateDpi;
	ULONG_PTR __xxxClientExpandStringW;
	ULONG_PTR __ClientCopyDDEIn1;
	ULONG_PTR __ClientCopyDDEIn2;
	ULONG_PTR __ClientCopyDDEOut1;
	ULONG_PTR __ClientCopyDDEOut2;
	ULONG_PTR __ClientCopyImage;
	ULONG_PTR __ClientEventCallback;
	ULONG_PTR __ClientFindMnemChar;
	ULONG_PTR __ClientFreeDDEHandle;
	ULONG_PTR __ClientFreeLibrary;
	ULONG_PTR __ClientGetCharsetInfo;
	ULONG_PTR __ClientGetDDEFlags;
	ULONG_PTR __ClientGetDDEHookData;
	ULONG_PTR __ClientGetListboxString;
	ULONG_PTR __ClientGetMessageMPH;
	ULONG_PTR __ClientLoadImage;
	ULONG_PTR __ClientLoadLibrary;
	ULONG_PTR __ClientLoadMenu;
	ULONG_PTR __ClientLoadLocalT1Fonts;
	ULONG_PTR __ClientPSMTextOut;
	ULONG_PTR __ClientLpkDrawTextEx;
	ULONG_PTR __ClientExtTextOutW;
	ULONG_PTR __ClientGetTextExtentPointW;
	ULONG_PTR __ClientCharToWchar;
	ULONG_PTR __ClientAddFontResourceW;
	ULONG_PTR __ClientThreadSetup;
	ULONG_PTR __ClientDeliverUserApc;
	ULONG_PTR __ClientNoMemoryPopup;
	ULONG_PTR __ClientMonitorEnumProc;
	ULONG_PTR __ClientCallWinEventProc;
	ULONG_PTR __ClientWaitMessageExMPH;
	ULONG_PTR __ClientWOWGetProcModule;
	ULONG_PTR __ClientWOWTask16SchedNotify;
	ULONG_PTR __ClientImmLoadLayout;
	ULONG_PTR __ClientImmProcessKey;
	ULONG_PTR __fnIMECONTROL;
	ULONG_PTR __fnINWPARAMDBCSCHAR;
	ULONG_PTR __fnGETTEXTLENGTHS2;
	ULONG_PTR __fnINLPKDRAWSWITCHWND;
	ULONG_PTR __ClientLoadStringW;
	ULONG_PTR __ClientLoadOLE;
	ULONG_PTR __ClientRegisterDragDrop;
	ULONG_PTR __ClientRevokeDragDrop;
	ULONG_PTR __fnINOUTMENUGETOBJECT;
	ULONG_PTR __ClientPrinterThunk;
	ULONG_PTR __fnOUTLPCOMBOBOXINFO2;
	ULONG_PTR __fnOUTLPSCROLLBARINFO;
	ULONG_PTR __fnINLPUAHDRAWMENU2;
	ULONG_PTR __fnINLPUAHDRAWMENUITEM;
	ULONG_PTR __fnINLPUAHDRAWMENU3;
	ULONG_PTR __fnINOUTLPUAHMEASUREMENUITEM;
	ULONG_PTR __fnINLPUAHDRAWMENU4;
	ULONG_PTR __fnOUTLPTITLEBARINFOEX;
	ULONG_PTR __fnTOUCH;
	ULONG_PTR __fnGESTURE;
	ULONG_PTR __fnPOPTINLPUINT4;
	ULONG_PTR __fnPOPTINLPUINT5;
	ULONG_PTR __xxxClientCallDefaultInputHandler;
	ULONG_PTR __fnEMPTY;
	ULONG_PTR __ClientRimDevCallback;
	ULONG_PTR __xxxClientCallMinTouchHitTestingCallback;
	ULONG_PTR __ClientCallLocalMouseHooks;
	ULONG_PTR __xxxClientBroadcastThemeChange;
	ULONG_PTR __xxxClientCallDevCallbackSimple;
	ULONG_PTR __xxxClientAllocWindowClassExtraBytes;
	ULONG_PTR __xxxClientFreeWindowClassExtraBytes;
	ULONG_PTR __fnGETWINDOWDATA;
	ULONG_PTR __fnINOUTSTYLECHANGE2;
	ULONG_PTR __fnHkINLPMOUSEHOOKSTRUCTEX2;
} KERNELCALLBACKTABLE;

typedef struct _PROCESS_BASIC_INFORMATION {
	PVOID Reserved1;                 // Reserved, typically unused
	PPEB PebBaseAddress;             // Pointer to the Process Environment Block (PEB)
	PVOID Reserved2[2];              // Reserved, typically unused
	ULONG_PTR UniqueProcessId;       // The unique ID of the process (PID)
	PVOID Reserved3;                 // Reserved, typically unused
} PROCESS_BASIC_INFORMATION;


typedef enum SYSTEM_INFORMATION_CLASS {
	SystemBasicInformation = 0,
	SystemProcessorInformation = 1,
	SystemPerformanceInformation = 2,
	SystemTimeOfDayInformation = 3,
	SystemPathInformation = 4,
	SystemProcessInfo = 5,
	SystemCallCountInformation = 6,
	SystemDeviceInformation = 7,
	SystemProcessorPerformanceInformation = 8,
	SystemFlagsInformation = 9,
	SystemCallTimeInformation = 10,
	SystemModuleInformation = 11,
	SystemLocksInformation = 12,
	SystemStackTraceInformation = 13,
	SystemPagedPoolInformation = 14,
	SystemNonPagedPoolInformation = 15,
	SystemHandleInformation = 16,
	SystemObjectInformation = 17,
	SystemPageFileInformation = 18,
	SystemVdmInstemulInformation = 19,
	SystemVdmBopInformation = 20,
	SystemFileCacheInformation = 21,
	SystemPoolTagInformation = 22,
	SystemInterruptInformation = 23,
	SystemDpcBehaviorInformation = 24,
	SystemFullMemoryInformation = 25,
	SystemLoadGdiDriverInformation = 26,
	SystemUnloadGdiDriverInformation = 27,
	SystemTimeAdjustmentInformation = 28,
	SystemSummaryMemoryInformation = 29,
	SystemNextEventIdInformation = 30,
	SystemEventIdsInformation = 31,
	SystemCrashDumpInformation = 32,
	SystemExceptionInformation = 33,
	SystemCrashDumpStateInformation = 34,
	SystemKernelDebuggerInformation = 35,
	SystemContextSwitchInformation = 36,
	SystemRegistryQuotaInformation = 37,
	SystemExtendServiceTableInformation = 38,
	SystemPrioritySeperation = 39,
	SystemPlugPlayBusInformation = 40,
	SystemDockInformation = 41,
	SystemPowerInfo = 42,
	SystemProcessorSpeedInformation = 43,
	SystemCurrentTimeZoneInformation = 44,
	SystemLookasideInformation = 45
} SYSTEM_INFORMATION_CLASS;

typedef enum _PROCESSINFOCLASS {
	ProcessBasicInformation = 0,
	ProcessQuotaLimits = 1,
	ProcessIoCounters = 2,
	ProcessVmCounters = 3,
	ProcessTimes = 4,
	ProcessBasePriority = 5,
	ProcessRaisePriority = 6,
	ProcessDebugPort = 7,
	ProcessExceptionPort = 8,
	ProcessAccessToken = 9,
	ProcessWow64Information = 10,
	ProcessImageFileName = 11,
	ProcessLdtInformation = 12,
	ProcessDeviceMap = 13,
	ProcessSessionInformation = 14,
	ProcessDebuggerFlags = 15,
	ProcessCookie = 16,
	ProcessImageBaseInformation = 17,
	ProcessDebugObjectHandle = 18,
	ProcessDebugFlags = 19,
	ProcessHandleTracing = 20,
	ProcessIoPriority = 21,
	ProcessExecuteFlags = 22,
	ProcessTlsInformation = 23,
	ProcessCookie32 = 24,
	ProcessImageInformation = 25,
	ProcessCycleTime = 26,
	ProcessPagePriority = 27,
	ProcessInstrumentationCallback = 28,
	ProcessSharedMemoryRegionAnalysis = 29,
	ProcessPriorityClass = 30,
	ProcessHandleInformation = 31,
	ProcessAffinityMask = 32,
	ProcessPriorityBoost = 33,
	ProcessDeviceMapObject = 34,
	ProcessSessionInformationProcess = 35,
	ProcessForegroundInformation = 36,
	ProcessBackgroundInformation = 37,
	ProcessHandleCount = 38,
	ProcessAffinityUpdateMode = 39,
	ProcessSectionInformation = 40,
	ProcessWow64InformationEx = 41,
	MaxProcessInfoClass = 42
} PROCESSINFOCLASS;


// Syscall definitions

// NtAllocateVirtualMemory
typedef NTSTATUS(NTAPI* _NtAllocateVirtualMemory)(
    IN HANDLE ProcessHandle,
    IN OUT PVOID* BaseAddress,
    IN ULONG_PTR ZeroBits,
    IN OUT PSIZE_T RegionSize,
    IN ULONG AllocationType,
    IN ULONG Protect
    );
// NtOpenProcessToken
typedef NTSTATUS(NTAPI* _NtOpenProcessToken)(
    IN HANDLE ProcessHandle,
    IN ACCESS_MASK DesiredAccess,
    OUT PHANDLE TokenHandle
    );

// NtAdjustPrivilegesToken
typedef NTSTATUS(NTAPI* _NtAdjustPrivilegesToken)(
    IN HANDLE TokenHandle,
    IN BOOLEAN DisableAllPrivileges,
    IN PTOKEN_PRIVILEGES NewState OPTIONAL,
    IN ULONG BufferLength,
    OUT PTOKEN_PRIVILEGES PreviousState OPTIONAL,
    OUT PULONG ReturnLength OPTIONAL
    );

// NtClose
typedef NTSTATUS(NTAPI* _NtClose)(
    IN HANDLE Handle
    );

// NtQuerySystemInformation
typedef NTSTATUS(NTAPI* _NtQuerySystemInformation)(
    IN SYSTEM_INFORMATION_CLASS SystemInformationClass,
    OUT PVOID SystemInformation,
    IN ULONG SystemInformationLength,
    OUT PULONG ReturnLength OPTIONAL
    );

// NtOpenProcess
typedef NTSTATUS(NTAPI* _NtOpenProcess)(
    OUT PHANDLE ProcessHandle,
    IN ACCESS_MASK DesiredAccess,
    IN POBJECT_ATTRIBUTES ObjectAttributes,
    IN PCLIENT_ID ClientId OPTIONAL
    );

// NtQueryInformationProcess
typedef NTSTATUS(NTAPI* _NtQueryInformationProcess)(
    IN HANDLE ProcessHandle,
    IN PROCESSINFOCLASS ProcessInformationClass,
    OUT PVOID ProcessInformation,
    IN ULONG ProcessInformationLength,
    OUT PULONG ReturnLength OPTIONAL
    );

// NtReadVirtualMemory
typedef NTSTATUS(NTAPI* _NtReadVirtualMemory)(
    IN HANDLE ProcessHandle,
    IN PVOID BaseAddress,
    OUT PVOID Buffer,
    IN SIZE_T BufferSize,
    OUT PSIZE_T NumberOfBytesRead OPTIONAL
    );

// NtProtectVirtualMemory
typedef NTSTATUS(NTAPI* _NtProtectVirtualMemory)(
    IN HANDLE ProcessHandle,
    IN OUT PVOID* BaseAddress,
    IN OUT PSIZE_T RegionSize,
    IN ULONG NewProtect,
    OUT PULONG OldProtect
    );

typedef NTSTATUS(NTAPI* _NtWriteVirtualMemory)(
    IN HANDLE ProcessHandle,
    IN PVOID BaseAddress,
    IN PVOID Buffer,
    IN SIZE_T BufferSize,
    OUT PSIZE_T NumberOfBytesWritten OPTIONAL
    );

typedef PVOID(NTAPI* _RtlAllocateHeap)(PVOID HeapHandle, ULONG Flags, SIZE_T Size);
typedef PVOID(NTAPI* _RtlReAllocateHeap)(PVOID HeapHandle, ULONG Flags, PVOID BaseAddress, SIZE_T Size);
typedef BOOLEAN(NTAPI* _RtlFreeHeap)(PVOID HeapHandle, ULONG Flags, PVOID BaseAddress);
typedef VOID(NTAPI* _RtlCopyMemory)(PVOID Destination, const VOID* Source, SIZE_T Size);
typedef VOID(NTAPI* _RtlFillMemory)(OUT PVOID Destination, IN SIZE_T Size, IN BYTE Fill); 


