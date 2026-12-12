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
0x00008d0c <+28>:	pop	{r6}            ; restore r6

; implicit return
0x00008d10 <+32>:	mov	r0, r3          ; return r3

; epilogue
0x00008d14 <+36>:	sub	sp, r11, #0
0x00008d18 <+40>:	pop	{r11}
0x00008d1c <+44>:	bx	lr
