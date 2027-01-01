08041698 <init_ABCDEFG>:
 8041698:	55                   	push   %ebp
 8041699:	89 e5                	mov    %esp,%ebp
 804169b:	53                   	push   %ebx
 804169c:	83 ec 14             	sub    $0x14,%esp
 804169f:	e8 fc fa ff ff       	call   80411a0 <__x86.get_pc_thunk.bx>
 80416a4:	81 c3 ec 28 00 00    	add    $0x28ec,%ebx
 80416aa:	83 ec 08             	sub    $0x8,%esp
 80416ad:	6a 00                	push   $0x0
 80416af:	8d 83 33 e2 ff ff    	lea    -0x1dcd(%ebx),%eax
 80416b5:	50                   	push   %eax
 80416b6:	e8 35 fa ff ff       	call   80410f0 <open@plt>
 80416bb:	83 c4 10             	add    $0x10,%esp
 80416be:	89 45 f4             	mov    %eax,-0xc(%ebp)
 80416c1:	83 ec 04             	sub    $0x4,%esp
 80416c4:	6a 04                	push   $0x4
 80416c6:	8d 45 f0             	lea    -0x10(%ebp),%eax
 80416c9:	50                   	push   %eax
 80416ca:	ff 75 f4             	push   -0xc(%ebp)
 80416cd:	e8 8e f9 ff ff       	call   8041060 <read@plt>
 80416d2:	83 c4 10             	add    $0x10,%esp
 80416d5:	83 f8 04             	cmp    $0x4,%eax
 80416d8:	74 1c                	je     80416f6 <init_ABCDEFG+0x5e>
 80416da:	83 ec 0c             	sub    $0xc,%esp
 80416dd:	8d 83 40 e2 ff ff    	lea    -0x1dc0(%ebx),%eax
 80416e3:	50                   	push   %eax
 80416e4:	e8 e7 f9 ff ff       	call   80410d0 <puts@plt>
 80416e9:	83 c4 10             	add    $0x10,%esp
 80416ec:	83 ec 0c             	sub    $0xc,%esp
 80416ef:	6a 00                	push   $0x0
 80416f1:	e8 ea f9 ff ff       	call   80410e0 <exit@plt>
 80416f6:	83 ec 0c             	sub    $0xc,%esp
 80416f9:	ff 75 f4             	push   -0xc(%ebp)
 80416fc:	e8 4f fa ff ff       	call   8041150 <close@plt>
 8041701:	83 c4 10             	add    $0x10,%esp
 8041704:	8b 45 f0             	mov    -0x10(%ebp),%eax
 8041707:	83 ec 0c             	sub    $0xc,%esp
 804170a:	50                   	push   %eax
 804170b:	e8 f0 f9 ff ff       	call   8041100 <srand@plt>
 8041710:	83 c4 10             	add    $0x10,%esp
 8041713:	e8 08 fa ff ff       	call   8041120 <rand@plt>
 8041718:	69 d0 ef be ad de    	imul   $0xdeadbeef,%eax,%edx
 804171e:	81 fa be ba fe ca    	cmp    $0xcafebabe,%edx
 8041724:	0f 93 c0             	setae  %al
 8041727:	0f b6 c0             	movzbl %al,%eax
 804172a:	69 c8 be ba fe ca    	imul   $0xcafebabe,%eax,%ecx
 8041730:	89 d0                	mov    %edx,%eax
 8041732:	29 c8                	sub    %ecx,%eax
 8041734:	89 83 7c 00 00 00    	mov    %eax,0x7c(%ebx)
 804173a:	e8 e1 f9 ff ff       	call   8041120 <rand@plt>
 804173f:	69 d0 ef be ad de    	imul   $0xdeadbeef,%eax,%edx
 8041745:	81 fa be ba fe ca    	cmp    $0xcafebabe,%edx
 804174b:	0f 93 c0             	setae  %al
 804174e:	0f b6 c0             	movzbl %al,%eax
 8041751:	69 c8 be ba fe ca    	imul   $0xcafebabe,%eax,%ecx
 8041757:	89 d0                	mov    %edx,%eax
 8041759:	29 c8                	sub    %ecx,%eax
 804175b:	89 83 80 00 00 00    	mov    %eax,0x80(%ebx)
 8041761:	e8 ba f9 ff ff       	call   8041120 <rand@plt>
 8041766:	69 d0 ef be ad de    	imul   $0xdeadbeef,%eax,%edx
 804176c:	81 fa be ba fe ca    	cmp    $0xcafebabe,%edx
 8041772:	0f 93 c0             	setae  %al
 8041775:	0f b6 c0             	movzbl %al,%eax
 8041778:	69 c8 be ba fe ca    	imul   $0xcafebabe,%eax,%ecx
 804177e:	89 d0                	mov    %edx,%eax
 8041780:	29 c8                	sub    %ecx,%eax
 8041782:	89 83 84 00 00 00    	mov    %eax,0x84(%ebx)
 8041788:	e8 93 f9 ff ff       	call   8041120 <rand@plt>
 804178d:	69 d0 ef be ad de    	imul   $0xdeadbeef,%eax,%edx
 8041793:	81 fa be ba fe ca    	cmp    $0xcafebabe,%edx
 8041799:	0f 93 c0             	setae  %al
 804179c:	0f b6 c0             	movzbl %al,%eax
 804179f:	69 c8 be ba fe ca    	imul   $0xcafebabe,%eax,%ecx
 80417a5:	89 d0                	mov    %edx,%eax
 80417a7:	29 c8                	sub    %ecx,%eax
 80417a9:	89 83 88 00 00 00    	mov    %eax,0x88(%ebx)
 80417af:	e8 6c f9 ff ff       	call   8041120 <rand@plt>
 80417b4:	69 d0 ef be ad de    	imul   $0xdeadbeef,%eax,%edx
 80417ba:	81 fa be ba fe ca    	cmp    $0xcafebabe,%edx
 80417c0:	0f 93 c0             	setae  %al
 80417c3:	0f b6 c0             	movzbl %al,%eax
 80417c6:	69 c8 be ba fe ca    	imul   $0xcafebabe,%eax,%ecx
 80417cc:	89 d0                	mov    %edx,%eax
 80417ce:	29 c8                	sub    %ecx,%eax
 80417d0:	89 83 8c 00 00 00    	mov    %eax,0x8c(%ebx)
 80417d6:	e8 45 f9 ff ff       	call   8041120 <rand@plt>
 80417db:	69 d0 ef be ad de    	imul   $0xdeadbeef,%eax,%edx
 80417e1:	81 fa be ba fe ca    	cmp    $0xcafebabe,%edx
 80417e7:	0f 93 c0             	setae  %al
 80417ea:	0f b6 c0             	movzbl %al,%eax
 80417ed:	69 c8 be ba fe ca    	imul   $0xcafebabe,%eax,%ecx
 80417f3:	89 d0                	mov    %edx,%eax
 80417f5:	29 c8                	sub    %ecx,%eax
 80417f7:	89 83 90 00 00 00    	mov    %eax,0x90(%ebx)
 80417fd:	e8 1e f9 ff ff       	call   8041120 <rand@plt>
 8041802:	69 d0 ef be ad de    	imul   $0xdeadbeef,%eax,%edx
 8041808:	81 fa be ba fe ca    	cmp    $0xcafebabe,%edx
 804180e:	0f 93 c0             	setae  %al
 8041811:	0f b6 c0             	movzbl %al,%eax
 8041814:	69 c8 be ba fe ca    	imul   $0xcafebabe,%eax,%ecx
 804181a:	89 d0                	mov    %edx,%eax
 804181c:	29 c8                	sub    %ecx,%eax
 804181e:	89 83 94 00 00 00    	mov    %eax,0x94(%ebx)
 8041824:	8b 93 7c 00 00 00    	mov    0x7c(%ebx),%edx
 804182a:	8b 83 80 00 00 00    	mov    0x80(%ebx),%eax
 8041830:	01 c2                	add    %eax,%edx
 8041832:	8b 83 84 00 00 00    	mov    0x84(%ebx),%eax
 8041838:	01 c2                	add    %eax,%edx
 804183a:	8b 83 88 00 00 00    	mov    0x88(%ebx),%eax
 8041840:	01 c2                	add    %eax,%edx
 8041842:	8b 83 8c 00 00 00    	mov    0x8c(%ebx),%eax
 8041848:	01 c2                	add    %eax,%edx
 804184a:	8b 83 90 00 00 00    	mov    0x90(%ebx),%eax
 8041850:	01 c2                	add    %eax,%edx
 8041852:	8b 83 94 00 00 00    	mov    0x94(%ebx),%eax
 8041858:	01 d0                	add    %edx,%eax
 804185a:	89 83 98 00 00 00    	mov    %eax,0x98(%ebx)
 8041860:	90                   	nop
 8041861:	8b 5d fc             	mov    -0x4(%ebp),%ebx
 8041864:	c9                   	leave
 8041865:	c3                   	ret
