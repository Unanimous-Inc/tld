	.option norvc
	.text
	.globl ext_func
ext_func:
	addi a0, zero, 7
	ret
	.data
	.globl ext_data
ext_data:
	.word 42
