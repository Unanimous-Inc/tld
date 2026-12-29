    .text
    .globl ext_func
    .type ext_func, %function
ext_func:
    mov x0, #7
    ret
    .size ext_func, .-ext_func
