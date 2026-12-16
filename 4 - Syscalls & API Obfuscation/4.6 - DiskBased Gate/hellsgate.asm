; hellsgate.asm — MASM x64
.code

HellsGate PROC
    mov  [wSystemCall], cx      
    ret
HellsGate ENDP

HellDescent PROC
    mov  r10, rcx               
    movzx eax, [wSystemCall]    
    syscall
    ret
HellDescent ENDP

END
