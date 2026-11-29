# Benign x64 Windows fixture. ExitProcess(0) is its only imported function.
.text
.globl main
main:
    subq $40, %rsp
    xorl %ecx, %ecx
    callq *__imp_ExitProcess(%rip)
.section .rdata,"dr"
.rept 512
.asciz "VNVP Team 03. This is a harmless compression comparison."
.endr
