    .text
    .globl _start
    .type _start, %function
_start:
    larl %r1, msg
    lgrl %r2, gvar@GOT
    brasl %r14, helper
    br %r14
    .size _start, .-_start

    .globl helper
    .type helper, %function
helper:
    br %r14
    .size helper, .-helper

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
