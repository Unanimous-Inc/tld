    .text
    .globl _start
    .type _start, %function
_start:
    bl ext_func
    adrp x0, :got:ext_func
    ldr x0, [x0, :got_lo12:ext_func]
    adrp x1, :got:my_data
    ldr x1, [x1, :got_lo12:my_data]
    adrp x2, _GLOBAL_OFFSET_TABLE_
    ldr x2, [x2, #:gotpage_lo15:my_data]
    b _start
    .size _start, .-_start

    .data
    .globl my_data
    .type my_data, %object
my_data:
    .quad 0x1122334455667788
    .size my_data, 8
