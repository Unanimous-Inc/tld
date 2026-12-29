    .text
    .globl _start
    .type _start, %function
_start:
    adrp x0, msg
    add x0, x0, :lo12:msg
    adrp x1, :got:gvar
    ldr x1, [x1, :got_lo12:gvar]
    adr x2, msg
    bl helper
    b helper2
    .size _start, .-_start

    .globl helper
    .type helper, %function
helper:
    ret

    .globl helper2
    .type helper2, %function
helper2:
    ret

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
