; assembly dump for function main

; prologue
0x00008d3c <+0>:	push	{r4, r11, lr}
0x00008d40 <+4>:	add	r11, sp, #8
0x00008d44 <+8>:	sub	sp, sp, #12

; key (r3) = 0
0x00008d48 <+12>:	mov	r3, #0

; store variable to memory
0x00008d4c <+16>:	str	r3, [r11, #-16]

; print prompt
0x00008d50 <+20>:	ldr	r0, [pc, #104]	; 0x8dc0 <main+132>
0x00008d54 <+24>:	bl	0xfb6c <printf>
0x00008d58 <+28>:	sub	r3, r11, #16

; take input
0x00008d5c <+32>:	ldr	r0, [pc, #96]	; 0x8dc4 <main+136>
0x00008d60 <+36>:	mov	r1, r3
0x00008d64 <+40>:	bl	0xfbd8 <__isoc99_scanf>

; key1; r4 as the accumulator; r4 = key1
0x00008d68 <+44>:	bl	0x8cd4 <key1>
0x00008d6c <+48>:	mov	r4, r0

; key2; r4 = key1 + key2
0x00008d70 <+52>:	bl	0x8cf0 <key2>
0x00008d74 <+56>:	mov	r3, r0
0x00008d78 <+60>:	add	r4, r4, r3

; key3; r2 = (key1 + key2) + key3
0x00008d7c <+64>:	bl	0x8d20 <key3>
0x00008d80 <+68>:	mov	r3, r0
0x00008d84 <+72>:	add	r2, r4, r3

; load key input variable to r3
0x00008d88 <+76>:	ldr	r3, [r11, #-16]

; sum (r2) == key (r3)?
0x00008d8c <+80>:	cmp	r2, r3

; jump to failure path if not equal
0x00008d90 <+84>:	bne	0x8da8 <main+108>

; success path
0x00008d94 <+88>:	ldr	r0, [pc, #44]	; 0x8dc8 <main+140>
0x00008d98 <+92>:	bl	0x1050c <puts>
0x00008d9c <+96>:	ldr	r0, [pc, #40]	; 0x8dcc <main+144>
0x00008da0 <+100>:	bl	0xf89c <system>
0x00008da4 <+104>:	b	0x8db0 <main+116>

; failure path
0x00008da8 <+108>:	ldr	r0, [pc, #32]	; 0x8dd0 <main+148>
0x00008dac <+112>:	bl	0x1050c <puts>

; return 0
0x00008db0 <+116>:	mov	r3, #0
0x00008db4 <+120>:	mov	r0, r3

; epilogue
0x00008db8 <+124>:	sub	sp, r11, #8
0x00008dbc <+128>:	pop	{r4, r11, pc}
0x00008dc0 <+132>:	andeq	r10, r6, r12, lsl #9
0x00008dc4 <+136>:	andeq	r10, r6, r12, lsr #9
0x00008dc8 <+140>:			; <UNDEFINED> instruction: 0x0006a4b0
0x00008dcc <+144>:			; <UNDEFINED> instruction: 0x0006a4bc
0x00008dd0 <+148>:	andeq	r10, r6, r4, asr #9
