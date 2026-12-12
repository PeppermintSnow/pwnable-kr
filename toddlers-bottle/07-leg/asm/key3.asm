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
