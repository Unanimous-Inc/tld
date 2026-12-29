.section .tdata,"awT",@progbits
.align 8
.globl ta
.type ta,@tls_object
ta: .long 11
.section .tbss,"awT",@nobits
.align 16
.globl tc
.type tc,@tls_object
tc: .zero 4
.section .data,"aw",@progbits
.globl g_dtpoff64
g_dtpoff64: .quad 0
.reloc g_dtpoff64, R_X86_64_DTPOFF64, ta
.globl g_dtpoff32
g_dtpoff32: .long 0
.reloc g_dtpoff32, R_X86_64_DTPOFF32, ta
.globl g_dtpmod
g_dtpmod: .quad 0
.reloc g_dtpmod, R_X86_64_DTPMOD64, ta
.globl g_tpoff64
g_tpoff64: .quad 0
.reloc g_tpoff64, R_X86_64_TPOFF64, ta
.globl g_tpoff32
g_tpoff32: .long 0
.reloc g_tpoff32, R_X86_64_TPOFF32, ta
