    .text
    .globl _start
    .type _start, %function
_start:
    brasl %r14, ext_func@PLT
    lgrl %r2, my_data@GOT
    larl %r3, ext_func@GOT
    larl %r4, _GLOBAL_OFFSET_TABLE_
    br %r4
    .size _start, .-_start

    .data
    .globl my_data
    .type my_data, %object
my_data:
    .quad 0x1122334455667788
    .size my_data, 8
