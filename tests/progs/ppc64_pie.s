.abiversion 2
.text
.globl _start
.type _start,@function
_start:
    addis 2, 12, .TOC.-_start@ha
    addi  2, 2, .TOC.-_start@l
    bl    ext_func
    addis 4, 2, ext_data@got@ha
    ld    4, ext_data@got@l(4)
    addis 5, 2, my_data@got@ha
    ld    5, my_data@got@l(5)
    bl    _start
    li    3, 0
    li    0, 1
    sc
.size _start, .-_start

.data
.globl my_data
.type my_data,@object
.size my_data, 8
my_data:
    .quad 0x99
