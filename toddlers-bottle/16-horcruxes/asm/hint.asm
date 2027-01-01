08041866 <hint>:
 8041866:	55                   	push   %ebp
 8041867:	89 e5                	mov    %esp,%ebp
 8041869:	53                   	push   %ebx
 804186a:	83 ec 04             	sub    $0x4,%esp
 804186d:	e8 2e f9 ff ff       	call   80411a0 <__x86.get_pc_thunk.bx>
 8041872:	81 c3 1e 27 00 00    	add    $0x271e,%ebx
 8041878:	83 ec 0c             	sub    $0xc,%esp
 804187b:	8d 83 54 e2 ff ff    	lea    -0x1dac(%ebx),%eax
 8041881:	50                   	push   %eax
 8041882:	e8 49 f8 ff ff       	call   80410d0 <puts@plt>
 8041887:	83 c4 10             	add    $0x10,%esp
 804188a:	83 ec 0c             	sub    $0xc,%esp
 804188d:	8d 83 90 e2 ff ff    	lea    -0x1d70(%ebx),%eax
 8041893:	50                   	push   %eax
 8041894:	e8 37 f8 ff ff       	call   80410d0 <puts@plt>
 8041899:	83 c4 10             	add    $0x10,%esp
 804189c:	90                   	nop
 804189d:	8b 5d fc             	mov    -0x4(%ebp),%ebx
 80418a0:	c9                   	leave
 80418a1:	c3                   	ret
