    .text
    .globl ext_func
    .type ext_func, %function
ext_func:
    jirl $zero, $ra, 0
    .size ext_func, .-ext_func
