	.text
	.globl _start
_start:
	call ext_func@plt
1:	auipc a0, %got_pcrel_hi(ext_data)
	ld a0, %pcrel_lo(1b)(a0)
2:	auipc a1, %pcrel_hi(my_data)
	addi a1, a1, %pcrel_lo(2b)
	jal zero, _start
	.data
	.globl my_data
my_data:
	.dword 5
	.globl my_ptr
my_ptr:
	.dword my_data
	.dword ext_data
