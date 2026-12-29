.global _start
.section .text
_start:
    mov $60, %rax
    xor %rdi, %rdi
    syscall
.global get_text_end
get_text_end:
    mov $script_text_end, %rax
    ret
.section .rodata
.global script_ro
script_ro:
    .ascii "tld"
.section .data
.global script_var
script_var:
    .quad 0xabcdef
.section .bss
.global script_bss
script_bss:
    .zero 8
