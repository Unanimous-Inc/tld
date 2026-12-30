    .text
    .globl _start
    .type _start, %function
_start:
    bl ext_func
    pcalau12i $a0, %got_pc_hi20(ext_func)
    ld.d $a0, $a0, %got_pc_lo12(ext_func)
    pcalau12i $a1, %got_pc_hi20(my_data)
    ld.d $a1, $a1, %got_pc_lo12(my_data)
    pcalau12i $a2, %pc_hi20(my_data)
    addi.d $a2, $a2, %pc_lo12(my_data)
    b _start
    .size _start, .-_start

    .data
    .globl my_data
    .type my_data, %object
my_data:
    .quad 0x1122334455667788
    .size my_data, 8
