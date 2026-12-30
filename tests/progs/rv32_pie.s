	.option norvc
	.text
	.globl _start
_start:
	call ext_func@plt
1:	auipc a0, %got_pcrel_hi(ext_data)
	lw a0, %pcrel_lo(1b)(a0)
2:	auipc a1, %pcrel_hi(my_data)
	addi a1, a1, %pcrel_lo(2b)
	jal zero, _start
	.data
	.globl my_data
my_data:
	.word 5
	.globl my_ptr
my_ptr:
	.word my_data
	.word ext_data
