0804150b <ropme>:
 804150b:	55                   	push   %ebp
 804150c:	89 e5                	mov    %esp,%ebp
 804150e:	53                   	push   %ebx
 804150f:	83 ec 74             	sub    $0x74,%esp
 8041512:	e8 89 fc ff ff       	call   80411a0 <__x86.get_pc_thunk.bx>
 8041517:	81 c3 79 2a 00 00    	add    $0x2a79,%ebx
 804151d:	83 ec 0c             	sub    $0xc,%esp
 8041520:	8d 83 b4 e1 ff ff    	lea    -0x1e4c(%ebx),%eax
 8041526:	50                   	push   %eax
 8041527:	e8 44 fb ff ff       	call   8041070 <printf@plt>
 804152c:	83 c4 10             	add    $0x10,%esp
 804152f:	83 ec 08             	sub    $0x8,%esp
 8041532:	8d 45 f0             	lea    -0x10(%ebp),%eax
 8041535:	50                   	push   %eax
 8041536:	8d 83 c1 e1 ff ff    	lea    -0x1e3f(%ebx),%eax
 804153c:	50                   	push   %eax
 804153d:	e8 ee fb ff ff       	call   8041130 <__isoc99_scanf@plt>
 8041542:	83 c4 10             	add    $0x10,%esp
 8041545:	e8 56 fb ff ff       	call   80410a0 <getchar@plt>
 804154a:	8b 55 f0             	mov    -0x10(%ebp),%edx
 804154d:	8b 83 7c 00 00 00    	mov    0x7c(%ebx),%eax
 8041553:	39 c2                	cmp    %eax,%edx
 8041555:	75 0a                	jne    8041561 <ropme+0x56>
 8041557:	e8 41 fd ff ff       	call   804129d <A>
 804155c:	e9 2d 01 00 00       	jmp    804168e <ropme+0x183>
 8041561:	8b 55 f0             	mov    -0x10(%ebp),%edx
 8041564:	8b 83 80 00 00 00    	mov    0x80(%ebx),%eax
 804156a:	39 c2                	cmp    %eax,%edx
 804156c:	75 0a                	jne    8041578 <ropme+0x6d>
 804156e:	e8 5c fd ff ff       	call   80412cf <B>
 8041573:	e9 16 01 00 00       	jmp    804168e <ropme+0x183>
 8041578:	8b 55 f0             	mov    -0x10(%ebp),%edx
 804157b:	8b 83 84 00 00 00    	mov    0x84(%ebx),%eax
 8041581:	39 c2                	cmp    %eax,%edx
 8041583:	75 0a                	jne    804158f <ropme+0x84>
 8041585:	e8 77 fd ff ff       	call   8041301 <C>
 804158a:	e9 ff 00 00 00       	jmp    804168e <ropme+0x183>
 804158f:	8b 55 f0             	mov    -0x10(%ebp),%edx
 8041592:	8b 83 88 00 00 00    	mov    0x88(%ebx),%eax
 8041598:	39 c2                	cmp    %eax,%edx
 804159a:	75 0a                	jne    80415a6 <ropme+0x9b>
 804159c:	e8 92 fd ff ff       	call   8041333 <D>
 80415a1:	e9 e8 00 00 00       	jmp    804168e <ropme+0x183>
 80415a6:	8b 55 f0             	mov    -0x10(%ebp),%edx
 80415a9:	8b 83 8c 00 00 00    	mov    0x8c(%ebx),%eax
 80415af:	39 c2                	cmp    %eax,%edx
 80415b1:	75 0a                	jne    80415bd <ropme+0xb2>
 80415b3:	e8 ad fd ff ff       	call   8041365 <E>
 80415b8:	e9 d1 00 00 00       	jmp    804168e <ropme+0x183>
 80415bd:	8b 55 f0             	mov    -0x10(%ebp),%edx
 80415c0:	8b 83 90 00 00 00    	mov    0x90(%ebx),%eax
 80415c6:	39 c2                	cmp    %eax,%edx
 80415c8:	75 0a                	jne    80415d4 <ropme+0xc9>
 80415ca:	e8 c8 fd ff ff       	call   8041397 <F>
 80415cf:	e9 ba 00 00 00       	jmp    804168e <ropme+0x183>
 80415d4:	8b 55 f0             	mov    -0x10(%ebp),%edx
 80415d7:	8b 83 94 00 00 00    	mov    0x94(%ebx),%eax
 80415dd:	39 c2                	cmp    %eax,%edx
 80415df:	75 0a                	jne    80415eb <ropme+0xe0>
 80415e1:	e8 e3 fd ff ff       	call   80413c9 <G>
 80415e6:	e9 a3 00 00 00       	jmp    804168e <ropme+0x183>
 80415eb:	83 ec 0c             	sub    $0xc,%esp
 80415ee:	8d 83 c4 e1 ff ff    	lea    -0x1e3c(%ebx),%eax
 80415f4:	50                   	push   %eax
 80415f5:	e8 76 fa ff ff       	call   8041070 <printf@plt>
 80415fa:	83 c4 10             	add    $0x10,%esp
 80415fd:	83 ec 0c             	sub    $0xc,%esp
 8041600:	8d 45 8c             	lea    -0x74(%ebp),%eax
 8041603:	50                   	push   %eax
 8041604:	e8 77 fa ff ff       	call   8041080 <gets@plt>
 8041609:	83 c4 10             	add    $0x10,%esp
 804160c:	83 ec 0c             	sub    $0xc,%esp
 804160f:	8d 45 8c             	lea    -0x74(%ebp),%eax
 8041612:	50                   	push   %eax
 8041613:	e8 28 fb ff ff       	call   8041140 <atoi@plt>
 8041618:	83 c4 10             	add    $0x10,%esp
 804161b:	8b 93 98 00 00 00    	mov    0x98(%ebx),%edx
 8041621:	39 d0                	cmp    %edx,%eax
 8041623:	75 57                	jne    804167c <ropme+0x171>
 8041625:	83 ec 08             	sub    $0x8,%esp
 8041628:	6a 00                	push   $0x0
 804162a:	8d 83 e4 e1 ff ff    	lea    -0x1e1c(%ebx),%eax
 8041630:	50                   	push   %eax
 8041631:	e8 ba fa ff ff       	call   80410f0 <open@plt>
 8041636:	83 c4 10             	add    $0x10,%esp
 8041639:	89 45 f4             	mov    %eax,-0xc(%ebp)
 804163c:	83 ec 04             	sub    $0x4,%esp
 804163f:	6a 64                	push   $0x64
 8041641:	8d 45 8c             	lea    -0x74(%ebp),%eax
 8041644:	50                   	push   %eax
 8041645:	ff 75 f4             	push   -0xc(%ebp)
 8041648:	e8 13 fa ff ff       	call   8041060 <read@plt>
 804164d:	83 c4 10             	add    $0x10,%esp
 8041650:	c6 44 05 8c 00       	movb   $0x0,-0x74(%ebp,%eax,1)
 8041655:	83 ec 0c             	sub    $0xc,%esp
 8041658:	8d 45 8c             	lea    -0x74(%ebp),%eax
 804165b:	50                   	push   %eax
 804165c:	e8 6f fa ff ff       	call   80410d0 <puts@plt>
 8041661:	83 c4 10             	add    $0x10,%esp
 8041664:	83 ec 0c             	sub    $0xc,%esp
 8041667:	ff 75 f4             	push   -0xc(%ebp)
 804166a:	e8 e1 fa ff ff       	call   8041150 <close@plt>
 804166f:	83 c4 10             	add    $0x10,%esp
 8041672:	83 ec 0c             	sub    $0xc,%esp
 8041675:	6a 00                	push   $0x0
 8041677:	e8 64 fa ff ff       	call   80410e0 <exit@plt>
 804167c:	83 ec 0c             	sub    $0xc,%esp
 804167f:	8d 83 00 e2 ff ff    	lea    -0x1e00(%ebx),%eax
 8041685:	50                   	push   %eax
 8041686:	e8 45 fa ff ff       	call   80410d0 <puts@plt>
 804168b:	83 c4 10             	add    $0x10,%esp
 804168e:	b8 00 00 00 00       	mov    $0x0,%eax
 8041693:	8b 5d fc             	mov    -0x4(%ebp),%ebx
 8041696:	c9                   	leave
 8041697:	c3                   	ret
