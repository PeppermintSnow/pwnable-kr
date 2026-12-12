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
