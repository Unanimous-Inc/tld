    .text
    .globl ext_func
    .type ext_func, %function
ext_func:
    lghi %r2, 7
    br %r14
    .size ext_func, .-ext_func
