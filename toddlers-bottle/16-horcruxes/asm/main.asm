080413fb <main>:
 80413fb:	lea    0x4(%esp),%ecx
 80413ff:	and    $0xfffffff0,%esp
 8041402:	push   -0x4(%ecx)
 8041405:	push   %ebp
 8041406:	mov    %esp,%ebp
 8041408:	push   %ebx
 8041409:	push   %ecx
 804140a:	sub    $0x10,%esp
 804140d:	call   80411a0 <__x86.get_pc_thunk.bx>
 8041412:	add    $0x2b7e,%ebx
 8041418:	mov    0x64(%ebx),%eax
 804141e:	mov    (%eax),%eax
 8041420:	push   $0x0
 8041422:	push   $0x2
 8041424:	push   $0x0
 8041426:	push   %eax
 8041427:	call   8041110 <setvbuf@plt>
 804142c:	add    $0x10,%esp
 804142f:	mov    0x60(%ebx),%eax
 8041435:	mov    (%eax),%eax
 8041437:	push   $0x0
 8041439:	push   $0x2
 804143b:	push   $0x0
 804143d:	push   %eax
 804143e:	call   8041110 <setvbuf@plt>
 8041443:	add    $0x10,%esp
 8041446:	sub    $0xc,%esp
 8041449:	push   $0x3c
 804144b:	call   80410c0 <alarm@plt>
 8041450:	add    $0x10,%esp
 8041453:	call   8041866 <hint>
 8041458:	call   8041698 <init_ABCDEFG>
 804145d:	sub    $0xc,%esp
 8041460:	push   $0x0
 8041462:	call   8041040 <seccomp_init@plt>
 8041467:	add    $0x10,%esp
 804146a:	mov    %eax,-0xc(%ebp)
 804146d:	push   $0x0
 804146f:	push   $0xad
 8041474:	push   $0x7fff0000
 8041479:	push   -0xc(%ebp)
 804147c:	call   8041090 <seccomp_rule_add@plt>
 8041481:	add    $0x10,%esp
 8041484:	push   $0x0
 8041486:	push   $0x5
 8041488:	push   $0x7fff0000
 804148d:	push   -0xc(%ebp)
 8041490:	call   8041090 <seccomp_rule_add@plt>
 8041495:	add    $0x10,%esp
 8041498:	push   $0x0
 804149a:	push   $0x127
 804149f:	push   $0x7fff0000
 80414a4:	push   -0xc(%ebp)
 80414a7:	call   8041090 <seccomp_rule_add@plt>
 80414ac:	add    $0x10,%esp
 80414af:	push   $0x0
 80414b1:	push   $0x3
 80414b3:	push   $0x7fff0000
 80414b8:	push   -0xc(%ebp)
 80414bb:	call   8041090 <seccomp_rule_add@plt>
 80414c0:	add    $0x10,%esp
 80414c3:	push   $0x0
 80414c5:	push   $0x4
 80414c7:	push   $0x7fff0000
 80414cc:	push   -0xc(%ebp)
 80414cf:	call   8041090 <seccomp_rule_add@plt>
 80414d4:	add    $0x10,%esp
 80414d7:	push   $0x0
 80414d9:	push   $0xfc
 80414de:	push   $0x7fff0000
 80414e3:	push   -0xc(%ebp)
 80414e6:	call   8041090 <seccomp_rule_add@plt>
 80414eb:	add    $0x10,%esp
 80414ee:	sub    $0xc,%esp
 80414f1:	push   -0xc(%ebp)
 80414f4:	call   80410b0 <seccomp_load@plt>
 80414f9:	add    $0x10,%esp
 80414fc:	call   804150b <ropme>
 8041501:	lea    -0x8(%ebp),%esp
 8041504:	pop    %ecx
 8041505:	pop    %ebx
 8041506:	pop    %ebp
 8041507:	lea    -0x4(%ecx),%esp
 804150a:	ret
