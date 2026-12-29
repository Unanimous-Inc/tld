    .text
    .globl _start
    .type _start, @function
/* Freestanding static-PIE startup: applies R_X86_64_RELATIVE entries from
 * .dynamic, then tail-calls spie_main and exits with its return value. */
_start:
    lea __ehdr_start(%rip), %r15     # runtime load base
    lea _DYNAMIC(%rip), %r12
    xor %r13, %r13                   # DT_RELA vaddr
    xor %r14, %r14                   # DT_RELASZ
    mov $24, %rbp                    # DT_RELAENT
.Ldyn_loop:
    mov (%r12), %rax
    cmp $7, %rax                     # DT_RELA
    je .Lfound_rela
    cmp $8, %rax                     # DT_RELASZ
    je .Lfound_relasz
    cmp $0, %rax                     # DT_NULL
    je .Lreloc_done
    add $16, %r12
    jmp .Ldyn_loop
.Lfound_rela:
    mov 8(%r12), %r13
    add $16, %r12
    jmp .Ldyn_loop
.Lfound_relasz:
    mov 8(%r12), %r14
    add $16, %r12
    jmp .Ldyn_loop
.Lreloc_done:
    test %r13, %r13
    jz .Lcall_main
    add %r15, %r13
    lea (%r13, %r14), %r14
.Lrela_loop:
    cmp %r14, %r13
    jae .Lcall_main
    mov 8(%r13), %rsi
    mov %esi, %esi                   # r_type
    cmp $8, %rsi                     # R_X86_64_RELATIVE
    jne .Lrel_next
    mov (%r13), %rdx                 # r_offset
    mov 16(%r13), %rax               # r_addend
    add %r15, %rax
    add %r15, %rdx
    mov %rax, (%rdx)
.Lrel_next:
    add %rbp, %r13
    jmp .Lrela_loop
.Lcall_main:
    call spie_main
    mov %eax, %edi
    mov $60, %eax
    syscall
    hlt
    .size _start, .-_start
