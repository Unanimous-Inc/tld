    .text
    .globl _start
    .type _start, %function
_start:
    pcalau12i $a0, %pc_hi20(msg)
    addi.d $a0, $a0, %pc_lo12(msg)
    pcalau12i $a1, %got_pc_hi20(gvar)
    ld.d $a1, $a1, %got_pc_lo12(gvar)
    bl helper
    b helper2
    .size _start, .-_start

    .globl helper
    .type helper, %function
helper:
    jirl $zero, $ra, 0

    .globl helper2
    .type helper2, %function
helper2:
    jirl $zero, $ra, 0

    .data
    .globl gvar
    .type gvar, %object
gvar:
    .quad 0x1122334455667788
    .size gvar, 8

    .globl gptr
    .type gptr, %object
gptr:
    .quad gvar
    .size gptr, 8

    .rodata
    .globl msg
    .type msg, %object
msg:
    .asciz "hi"
    .size msg, 3
