.abiversion 2
.text
.globl ext_func
.type ext_func,@function
ext_func:
    addi 3, 3, 10
    blr
.size ext_func, .-ext_func

.data
.globl ext_data
.type ext_data,@object
.size ext_data, 8
ext_data:
    .quad 0x1234
