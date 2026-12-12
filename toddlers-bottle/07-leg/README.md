# leg
**Tier**: toddlers-bottle  
**Points:** 5pts  
**Vulnerability:** [CWE-259: Use of Hard-coded Password](https://cwe.mitre.org/data/definitions/259.html)  
**Concepts:** ARM Assembly  
**Date:** 2026-12-07

> Daddy told me I should study ARM architecture.  
> But I know Intel architecture and it should be similar.  
> Why bother to study ARM?  
> [leg - pwnable.kr](https://pwnable.kr/play/21)

## 1. Recon

The source code (`leg.c`) demands an input that must be equal to the sum of
the return values of the three invoked functions.

```c
int key1() {
    asm(...);
}

int key2() {
    asm(...);
}

int key3() {
    asm(...);
}

int main() {
    int key = 0;
    ...
    scanf("%d", &key);
    if ((key1() + key2() + key3()) == key) {
        // pass
        // write flag to stdin
		int fd = open("flag", O_RDONLY);
		char buf[100];
		int r = read(fd, buf, 100);
		write(0, buf, r);
    } else {
        // fail
    }
    return 0;
}
```

Above is a simplified view of the source code. As seen here, the three invoked
functions run raw assembly instructions without an explicit return statement.
Although not shown, the assembly part of this code uses ARM instructions. Each
of these functions will be analyzed thoroughly in the next section.

To summarize, we simply have to enter a value equal to the sum of the three 
invoked functions' return values, and view the flag written to the standard 
input.

## 2. Exploit

### 2.1. Implicit Return

Before moving forward, a common trait found among the key functions is the lack
of an explicit return statement. As stated in the C standard, using the return 
value of a function which lacks a return statement is undefined 
behavior[^c-std]. So, how can we calculate the sum of its return values when 
there is no explicit return statement? 

We first have to understand the assembly underneath. In ARM assembly, the 
registers `r0` to `r3` are scratch registers, that is, a register that is 
frequently used for temporary calculations without pushing its values to the
stack first. More importantly, `r0` holds the return value for functions that 
return word-sized fundamental datatypes such as `int` and 
`float`[^git-arm-return].

One thing that can be observed commonly among the assembly dumps on each of our
key functions is the instruction `mov r0, r3` near the function epilogue. From 
this, we now know that it returns whatever is stored in `r3`, but why does it 
do that on its own?

Internally, GCC creates a tree node for a non-void function's return value
(`RESULT_DECL`) and maps it to a pseudo-register during RTL 
generation[^gccint-declarations]. Even when a value is never explicitly assigned
to it, GCC's register allocator still assigns that uninitialized pseudo-register 
to a real hardware register[^gccint-rtl-passes]. To choose which hardware 
register to use, the compiler consults its target-specific `REG_ALLOC_ORDER` 
macro, which defines the preferred order of register allocation.

Piecing these details together, we conclude that GCC emits an instruction 
`mov r0, r?`, where `r?` is the first register listed in `REG_ALLOC_ORDER`,
before returning if the non-void function does not have an explicit return 
statement. 

Upon inspecting GCC's ARM backend, we find that the first few registers defined
in `REG_ALLOC_ORDER` are `r3`, `r2`, `r1`, `r0`[^git-gcc-arm]. This explains why
`r3` is consistently selected and copied to `r0` across our key functions.

### 2.2. Key 1

```c
int key1(){
	asm("mov r3, pc\n");
}
```

```asm 
; assembly dump for function key1

; prologue
0x00008cd4 <+0>:	push	{r11}
0x00008cd8 <+4>:	add	r11, sp, #0

; specified instruction
0x00008cdc <+8>:	mov	r3, pc          ; r3 = pc

; implicit return
0x00008ce0 <+12>:	mov	r0, r3          ; return r3

; epilogue
0x00008ce4 <+16>:	sub	sp, r11, #0
0x00008ce8 <+20>:	pop	{r11}
0x00008cec <+24>:	bx	lr
```

The `key1` function specifies a single instruction: copy the value of the 
program counter (`pc`) to register `r3`.

Before continuing, it is useful to understand the two instruction states of an 
ARM processor: the ARM state which holds 32-bit instructions, and the Thumb 
state which holds 16-bit instructions. The key distinction between the two can
be observed through the byte offsets between instructions, with the ARM state 
having intervals of 4 bytes, while the Thumb state having intervals of 2 bytes
[^arm-instruction-sets]. Judging from the memory addresses in the assembly dump,
we infer that we are currently in ARM state.

From the assembly dump, we see that the address of our specified instruction is 
`0x00008cdc`. Reading the value of the `pc` register returns the current memory 
address plus eight bytes[^arm-registers]. As such, we offset our current 
instruction address by eight bytes (`0x00008cdc` + `0x08`), which yields
our final `pc` value of `0x00008ce4`. 

Following the execution of our specified instruction, the program moves the 
value of `r3` to `r0`, which means that the return value for `key1` is the value
of `pc` at `0x00008cdc`, which is `0x00008ce4` (`0x00008ce4` == `pc` == `r3` == `r0`).

### 2.3. Key 2

```c
int key2() {
    asm(
            "push   {r6}        \n"
            "add    r6, pc, $1  \n"
            "bx	    r6          \n"
            ".code  16          \n"
            "mov    r3, pc      \n"
            "add    r3, $0x4    \n"
            "push   {r3}        \n"
            "pop	{pc}        \n"
            ".code	32          \n"
            "pop	{r6}        \n"
       );
}
```

```asm 
; assembly dump for function key2

; prologue
0x00008cf0 <+0>:	push	{r11}
0x00008cf4 <+4>:	add	r11, sp, #0

; branch and exchange
0x00008cf8 <+8>:	push	{r6}		; save r6
0x00008cfc <+12>:	add	r6, pc, #1      ; r6 = pc + 0x1
0x00008d00 <+16>:	bx	r6              ; jump to r6 and switch states

; thumb state 
0x00008d04 <+20>:	mov	r3, pc          ; r3 = pc 
0x00008d06 <+22>:	adds	r3, #4      ; r3 = r3 + 0x4
0x00008d08 <+24>:	push	{r3}        ; save r3
0x00008d0a <+26>:	pop	{pc}            ; restore pc
0x00008d0c <+28>:	pop	{r6}		    ; restore r6

; implicit return
0x00008d10 <+32>:	mov	r0, r3          ; return r3

; epilogue
0x00008d14 <+36>:	sub	sp, r11, #0
0x00008d18 <+40>:	pop	{r11}
0x00008d1c <+44>:	bx	lr
```

The `key2` function works in a similar vein as `key1`, except its relevant
segment operates in Thumb state. First, pay attention to the branch and exchange
(`bx`) instruction. To summarize what `bx` does, it jumps to the memory address
specified in the register and switches between ARM to Thumb and vice versa
[^arm-branches]. 

```asm 
...
; branch and exchange
0x00008cf8 <+8>:	push	{r6}		; save r6
0x00008cfc <+12>:	add	r6, pc, #1      ; r6 = pc + 0x1
0x00008d00 <+16>:	bx	r6              ; jump to r6 and switch states
...
```

Zooming in at `0x00008cfc`, `r6` is set to `pc` plus 1 byte. For this 
instruction, `pc` is `0x00008d04` (`0x00008cfc` + `0x8`). As specified in the
instruction, we add 1 byte, therefore `r6` is `0x00008d05`.

In the next instruction (`bx r6`), the program jumps to the address stored in 
`r6`. Even if our memory address `0x00008d05` is not 4-byte aligned, `bx` lands
on `0x00008d04` because the lowest bit is not used as part of the address, which
effectively makes it a 4-byte aligned address[^arm-branches-explained].

```asm 
...
; thumb state 
0x00008d04 <+20>:	mov	r3, pc          ; r3 = pc 
0x00008d06 <+22>:	adds	r3, #4      ; r3 = r3 + 0x4
0x00008d08 <+24>:	push	{r3}        ; save r3
0x00008d0a <+26>:	pop	{pc}            ; restore pc
0x00008d0c <+28>:	pop	{r6}		    ; restore r6

; implicit return
0x00008d10 <+32>:	mov	r0, r3          ; return r3
...
```

The `bx` instruction lands on its neighbor, which loads the value of `pc` to 
`r3`. The next instruction then adds four to `r3`, does some push and pop 
operations, and finally uses `r3` as the return value. Tracing these sequence
of instructions:  
| Memory Address | Instruction   | `r3`         |
| -------------- | ------------- | ------------ |
| `0x00008d04`   | `mov r3, pc`  | `0x00008d08` |
| `0x00008d06`   | `adds r3, #4` | `0x00008d0c` |

Therefore, the return value of `key2` is `0x00008d0c`.

### 2.4. Key 3

```c
int key3() {
    asm("mov r3, lr\n");
}
```

```asm
; assembly dump for function key3

; prologue
0x00008d20 <+0>:	push	{r11}
0x00008d24 <+4>:	add	r11, sp, #0

; specified instruction
0x00008d28 <+8>:	mov	r3, lr          ; r3 = lr

; implicit return
0x00008d2c <+12>:	mov	r0, r3          ; return r3

; epilogue
0x00008d30 <+16>:	sub	sp, r11, #0
0x00008d34 <+20>:	pop	{r11}
0x00008d38 <+24>:	bx	lr
```

`key3` works very similarly to `key1`, but returns `lr` instead of `pc`. The 
link register (`lr`) holds the return address of a function call[^arm-registers],
which it receives once the branch with link (`bl`) instruction is invoked. With
this in mind, the missing piece here is the `main` function's disassembly, so we
can pinpoint the value of `lr`. 

```asm 
; truncated assembly dump for function main

...
; key3; r2 = (key1 + key2) + key3
0x00008d7c <+64>:	bl	0x8d20 <key3>
0x00008d80 <+68>:	mov	r3, r0
0x00008d84 <+72>:	add	r2, r4, r3
...
```

In the assembly dump of the `main` function, we locate the function call to 
`key3` located at `0x00008d7c`. In this case, `lr` holds the memory address of 
the next instruction, which is `0x00008d80`.

### 2.5. Calculating the key

From the previous sections, we pinned down the return values of each key 
function. All that is left now is to sum these values and enter it as input to
the program to retrieve the flag.

| Function | Return Value |
| -------- | ------------ |
| `key1`   | `0x00008ce4` |
| `key2`   | `0x00008d0c` |
| `key3`   | `0x00008d80` |

Adding these values yield `0x0001a770` or 108400 in base 10. All that is left 
now is to enter this key to the program.

```bash 
$ socat STDIO,raw,echo=0,opost,onlcr TCP:pwnable.kr:10007
$ ./leg
Daddy has very strong arm! : 108400
Congratz!
[REDACTED]
```

## 3. References

[^arm-instruction-sets]: [ARM Cortex-A Series (Armv7-A) Programmer’s Guide - The ARM instruction sets](https://support.arm.com/documentation/den0013/0400/Introduction-to-Assembly-Language/The-ARM-instruction-sets?lang=en)  
[^arm-branches]: [ARM Cortex-A Series (Armv7-A) Programmer’s Guide - Branches](https://support.arm.com/documentation/den0013/0400/ARM-Thumb-Unified-Assembly-Language-Instructions/Branches?lang=en)  
[^arm-branches-explained]: [ARM Community - Branch and call sequences explained](https://developer.arm.com/community/arm-community-blogs/b/architectures-and-processors-blog/posts/branch-and-call-sequences-explained)  
[^arm-registers]: [ARM Cortex-A Series (Armv7-A) Programmer’s Guide - Registers](https://support.arm.com/documentation/den0013/0400/ARM-Processor-Modes-and-Registers/Registers)  
[^c-std]: [ISO/IEC 9899:202y — N3998 working draft](https://www.open-std.org/jtc1/sc22/wg14/www/docs/n3998.pdf)
[^gccint-declarations]: [GCC Internals - 8.5 Declarations](https://gcc.gnu.org/onlinedocs/gcc-3.4.5/gccint/Declarations.html)
[^gccint-rtl-passes]: [GCC Internals - 9.6 RTL passes](https://gcc.gnu.org/onlinedocs/gccint/RTL-passes.html)
[^git-arm-return]: [GitHub - ARM-software/abi-aa aapcs32.rst](https://github.com/ARM-software/abi-aa/blob/main/aapcs32/aapcs32.rst)
[^git-gcc-arm]: [GitHub - gccmirror/gcc arm.h](https://github.com/gcc-mirror/gcc/blob/master/gcc/config/arm/arm.h)
