	.option norvc
	.text
	.globl _start
_start:
1:	auipc a0, %pcrel_hi(msg)
	addi a0, a0, %pcrel_lo(1b)
2:	auipc a1, %got_pcrel_hi(gvar)
	ld a1, %pcrel_lo(2b)(a1)
	lui a2, %hi(gvar)
	addi a2, a2, %lo(gvar)
3:	lui a3, %hi(gvar)
	lui a4, %hi(gvar)
	sw a3, %lo(gvar)(a4)
	call helper
	call helper2
4:	auipc t0, 0
	jalr ra, t0, 0
	.reloc 4b, R_RISCV_CALL, helper2
	beq a0, a1, 1b
	jal zero, helper2
5:	auipc a5, %pcrel_hi(gvar)
	sw a0, %pcrel_lo(5b)(a5)
	.globl helper
helper:
	ret
	.globl helper2
helper2:
	ret
	.section .rodata
	.globl msg
msg:
	.asciz "rv64"
	.data
	.globl gvar
gvar:
	.dword 7
