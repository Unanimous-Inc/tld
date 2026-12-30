.abiversion 2
.text
.globl _start
.type _start,@function
_start:
    addis 2, 12, .TOC.-_start@ha
    addi  2, 2, .TOC.-_start@l
    addis 3, 2, gvar@toc@ha
    ld    3, gvar@toc@l(3)
    addis 4, 2, gvar@got@ha
    ld    4, gvar@got@l(4)
    bl    helper
    bl    helper2
    cmpdi 3, 0
    beq   helper2
    li    3, 0
    li    0, 1
    sc
.size _start, .-_start

.globl helper
.type helper,@function
helper:
    addi 3, 3, 1
    blr
.size helper, .-helper

.globl helper2
.type helper2,@function
helper2:
    addi 3, 3, 2
    blr
.size helper2, .-helper2

.data
.globl gvar
.type gvar,@object
.size gvar, 8
gvar:
    .quad 0x1122334455667788
.globl gptr
.type gptr,@object
.size gptr, 8
gptr:
    .quad gvar
.globl halfp
.type halfp,@object
.size halfp, 2
halfp:
    .short gvar@l
