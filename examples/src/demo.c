// demo.c — classic ret2plt-leak -> ret2libc challenge (for pwntemplate demo)
//   * No canary, No PIE, NX on  -> straight ROP
//   * No system()/"/bin/sh" in binary -> must leak libc via puts@GOT
//   * setvbuf() so the leak actually flushes over a pipe
//   * a small gadget stash guarantees pop rdi / pop rsi;r15 exist
#include <stdio.h>
#include <unistd.h>

// Gadget stash (kept in .text so ROPgadget/pwntemplate can find them)
__asm__(
    ".text\n"
    ".globl _gadgets\n"
    "_gadgets:\n"
    "   pop %rdi\n   ret\n"
    "   pop %rsi\n   pop %r15\n   ret\n"
    "   pop %rdx\n   ret\n"
);

void vuln(void) {
    char buf[64];
    read(0, buf, 256);          // overflow: 64-byte buf, 256 bytes read
}

int main(void) {
    setvbuf(stdout, 0, 2, 0);
    puts("Overflow me:");
    vuln();
    return 0;
}
