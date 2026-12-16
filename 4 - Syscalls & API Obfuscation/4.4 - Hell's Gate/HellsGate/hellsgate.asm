; Hell's Gate
; Dynamic system call invocation
;
; by smelly__vx (@RtlMateusz) and am0nsec (@am0nsec)

.data
    wSystemCall DWORD 000h        ; Global variable used to store the System Service Number (SSN).

.code

    HellsGate PROC                ; Procedure that receives and stores the SSN.

        mov wSystemCall, 000h     ; Clear any previously stored SSN.
        mov wSystemCall, ecx      ; Store the SSN passed as the first function argument (ECX).

        ret                       ; Return to the caller.

    HellsGate ENDP

    HellDescent PROC              ; Procedure that performs the actual system call.

        mov r10, rcx              ; Copy RCX to R10 as required by the Windows x64 syscall convention.
        mov eax, wSystemCall      ; Load the previously stored SSN into EAX.

        syscall                   ; Transition to kernel mode and invoke the selected system service.
        ret                       ; Return to the caller after the syscall completes.

    HellDescent ENDP

end                               ; End of the assembly module.