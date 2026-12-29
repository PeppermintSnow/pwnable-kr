# memcpy
**Tier**: toddlers-bottle  
**Points:** 10pts  
**Vulnerability:** [CWE-188: Reliance on Data/Memory Layout](https://cwe.mitre.org/data/definitions/188.html)  
**Concepts:** Memory Alignment, Malloc Behavior, SIMD  
**Date:** 2026-12-29

> Are you tired of hacking?, take some rest here.  
> Just help me out with my small experiment regarding memcpy performance.  
> after that, flag is yours.  
> [memcpy - pwnable.kr](https://pwnable.kr/play/52)

## 1. Recon

### 1.1. Basic Analysis

The source code (`memcpy.c`) contains sequences of experiments where the user 
inputs sizes to test for the `slow_memcpy` and `fast_memcpy` functions.

```c 
// gcc -o memcpy memcpy.c -m32 -lm
// ...
char* slow_memcpy(char* dest, const char* src, size_t len) {
    for (size_t i=0; i < len; i++)
        dest[i] = src[i];
    return dest;
}

char* fast_memcpy(char* dest, const char* src, size_t len){
    // 64-byte block fast copy
    if (len >= 64) {
        size_t i = len / 64;
        len &= (64-1);
        while (i-- > 0) {
            __asm__ __volatile__ (
                    "movdqa (%0), %%xmm0\n"
                    "movdqa 16(%0), %%xmm1\n"
                    "movdqa 32(%0), %%xmm2\n"
                    "movdqa 48(%0), %%xmm3\n"
                    "movntps %%xmm0, (%1)\n"
                    "movntps %%xmm1, 16(%1)\n"
                    "movntps %%xmm2, 32(%1)\n"
                    "movntps %%xmm3, 48(%1)\n"
                    ::"r"(src),"r"(dest):"memory");
            dest += 64;
            src += 64;
        }
    }

    // byte-to-byte slow copy
    if (len) 
        slow_memcpy(dest, src, len);
    return dest;
}

int main(void){
    // ...
    // take user inputs in growing exponents of 2
    // ...

    // run experiment
    for (size_t i = 0; i < 10; i++) {
        size = sizes[i];
        printf("experiment %d : memcpy with buffer size %d\n", i+1, size);
        dest = malloc(size);

        memcpy(cache1, cache2, 0x4000);		// to eliminate cache effect
        t1 = rdtsc();
        slow_memcpy(dest, src, size);		// byte-to-byte memcpy
        t2 = rdtsc();
        printf("ellapsed CPU cycles for slow_memcpy : %llu\n", t2-t1);

        memcpy(cache1, cache2, 0x4000);		// to eliminate cache effect
        t1 = rdtsc();
        fast_memcpy(dest, src, size);		// block-to-block memcpy
        t2 = rdtsc();
        printf("ellapsed CPU cycles for fast_memcpy : %llu\n", t2-t1);
        printf("\n");
    }

    // success; print flag
    return 0;
}

// ...
```

The program consists of two key functions; `slow_memcpy` which performs 
byte-by-byte copies from `src` to `dest`, and `fast_memcpy` which performs
64-byte block copies given that the size is large enough. The program starts
by asking the user for ten numbers with values capped in growing exponents of 2
(i.e., 8-16, 16-32, ..., 2048-4096, 4096-8192). Following this, it runs the 
benchmarks using the provided sizes on the two key functions. After successful
execution, the flag is printed.

Although it sounds easy enough, naively entering sizes would most likely result 
in a segmentation fault. This is due to the assumptions of the raw assembly 
inside `fast_memcpy`, which requires 16-byte aligned memory addresses.

### 1.2. SIMD Instructions

Single-Instruction, Multiple Data (SIMD) refers to the execution of a single 
instruction simultaneously on multiple data elements, which is essentially a form
of parallel processing[^gfg-flynns-taxonomy]. Streaming SIMD Extensions (SSE) is
an x86 SIMD instruction set that introduces 128-bit data registers known as 
`xmm` registers, which our program uses[^intel-v1]. In `fast_memcpy`, two SIMD
instructions are present: `movdqa` and `movntps`.

```asm 
movdqa	(%0),	%%xmm0
movdqa	16(%0),	%%xmm1
movdqa	32(%0),	%%xmm2
movdqa	48(%0),	%%xmm3
movntps	%%xmm0,	(%1)
movntps	%%xmm1,	16(%1)
movntps	%%xmm2,	32(%1)
movntps	%%xmm3,	48(%1)
```

In the source code, the `movdqa` instructions load the vector registers (`xmm`)
with data from the `src` pointer. Following this, the `movntps` instructions
move the values of the loaded vector registers to the offsets of the `dest` 
pointer[^intel-v2]. Basically, these act as `dest[i] = src[i]`, but done in 
64-byte blocks.

The problem arises when this set of instructions run on a memory address that is
not 16-byte aligned, as they will generate an exception otherwise. To be more
specific, `movntps` generates a `#GP` exception in this challenge, although 
`movdqa` can also trigger the same fault.

### 1.3. `malloc` Behavior

As one might know, `malloc` divides the heap into chunks of differing sizes. 
Aside from the payload, each chunk also holds a header which contains metadata
about its size.

```
        ...        
| --------------- |
| 1  prev_size    | (overlapped by previous chunk while in-use)
| --------------- |
| 1  size|flag    | 
| --------------- |  
|                 |   
|                 | 
| 1   payload     | (extends into chunk 2's prev_size slot)  
|                 | 
|                 |
| --------------- |
| 2  size|flag    |
| --------------- | 
|                 | 
|                 | 
| 2   payload     |  
|                 | 
|                 |
| --------------- |
        ...        
```

Above is a simplified representation of how a chunk is laid out in the heap.
Each chunk starts with an 8-byte header; 4 bytes for the previous chunk's size, 
and another 4 bytes for the current chunk's size and its flags. If the preceding
chunk is in use, its payload overlaps the next chunk's `prev_size` slot. 
Otherwise, the slot holds the preceding chunk's size to support backward
coalescing[^glibc-wiki-malloc].

```c 
static __always_inline size_t checked_request2size (size_t req) {
    if (__glibc_unlikely (req > PTRDIFF_MAX))
        return SIZE_MAX;

    size_t rs = req + CHUNK2USER_OVERHEAD + MALLOC_ALIGN_MASK;

    return (rs < MINSIZE ? MINSIZE : (rs) & ~MALLOC_ALIGN_MASK);
}
```

The `checked_request2size` in the `glibc`'s `malloc.c` source code converts the
requested size to the internal size, which accounts for the header 
(`CHUNK2USER_OVERHEAD`) and the byte alignment, floored to `MINSIZE`. The 
`CHUNK2USER_OVERHEAD` is typically defined as `SIZE_SZ`, which corresponds to
`size_t` (usually 4 bytes)[^glibc-malloc].

As such, we can assume that each chunk is `N + 4` bytes at minimum (subject to 
`MINSIZE`), then rounded up depending on the allocator's alignment boundary 
`MALLOC_ALIGN_MASK`[^glibc-wiki-malloc].

Since the source code hints that it is to be compiled for 32-bit environments,
we can assume that the memory addresses returned by `malloc` are aligned to 
8-byte boundaries[^glibc-wiki-malloc].

### 1.4. Conclusion

Therefore, to successfully run the benchmarks, we need to provide values that 
would result in 16-byte aligned memory addresses, while keeping `malloc`'s 
behavior in mind.

## 2. Exploit

Since the `malloc`s are never freed in the challenge, each prior allocation
would affect the alignment of its subsequent allocation. To avoid the headache 
of having to keep track of these, we will instead force 16-byte multiples on the
chunk stride level, rather than the payload itself, for all sizes.

Since we have already retrieved the function which `malloc` uses to compute
its actual size, we can integrate this into a Python script, use the appropriate
values for the constants according to the 32-bit environment, and brute-force 
our way until the resolved size returns a multiple of 16.

The appropriate values for the relevant constants can be found on `glibc`'s 
source tree, particularly, in the following files:
- `malloc/malloc.c`[^glibc-malloc]
- `sysdeps/generic/malloc-size.h`[^glibc-malloc-size]

```python 
from pwn import * 

def get_internal_size(req):
    # citing directly from glibc's malloc source code
    # size_t rs = req + CHUNK2USER_OVERHEAD + MALLOC_ALIGN_MASK;
    # assuming a 32-bit environment:
    # - CHUNK2USER_OVERHEAD -> SIZE_SZ -> sizeof(size_t) -> 4 bytes
    # - MALLOC_ALIGN_MASK -> (MALLOC_ALIGNMENT - 1) -> (8 - 1) -> 7 bytes
    return (req + 4 + 7) & ~7

io = remote("pwnable.kr", 10014)

for e in range(4, 14):
    req_size = 2 ** (e - 1) # lower bound of the range
    internal_size = get_internal_size(req_size)

    # brute-force until the resolved size is a multiple of 16
    while internal_size % 16:
        req_size += 1
        internal_size = get_internal_size(req_size)
    
    io.send(f"{req_size}\n".encode("utf-8"))

data = io.recvuntil(b"flag :")
io.unrecv(data)
print(io.recv().decode("utf-8").strip())
```

With the following script, we capture the flag by invoking it:
```bash 
$ python exploit.py
[+] Opening connection to pwnable.kr on port 10014: Done
Hey, I have a boring assignment for CS class.. :(
The assignment is simple.
-----------------------------------------------------
- What is the best implementation of memcpy?        -
- 1. implement your own slow/fast version of memcpy -
- 2. compare them with various size of data         -
- 3. conclude your experiment and submit report     -
-----------------------------------------------------
This time, just help me out with my experiment and get flag
No fancy hacking, I promise :D
specify the memcpy amount between 8 ~ 16 : 8
specify the memcpy amount between 16 ~ 32 : 21
specify the memcpy amount between 32 ~ 64 : 37
specify the memcpy amount between 64 ~ 128 : 69
specify the memcpy amount between 128 ~ 256 : 133
specify the memcpy amount between 256 ~ 512 : 261
specify the memcpy amount between 512 ~ 1024 : 517
specify the memcpy amount between 1024 ~ 2048 : 1029
specify the memcpy amount between 2048 ~ 4096 : 2053
specify the memcpy amount between 4096 ~ 8192 : 4101
ok, lets run the experiment with your configuration
experiment 1 : memcpy with buffer size 8
ellapsed CPU cycles for slow_memcpy : 3162
ellapsed CPU cycles for fast_memcpy : 392

experiment 2 : memcpy with buffer size 21
ellapsed CPU cycles for slow_memcpy : 470
ellapsed CPU cycles for fast_memcpy : 430

experiment 3 : memcpy with buffer size 37
ellapsed CPU cycles for slow_memcpy : 396
ellapsed CPU cycles for fast_memcpy : 620

experiment 4 : memcpy with buffer size 69
ellapsed CPU cycles for slow_memcpy : 928
ellapsed CPU cycles for fast_memcpy : 288

experiment 5 : memcpy with buffer size 133
ellapsed CPU cycles for slow_memcpy : 1850
ellapsed CPU cycles for fast_memcpy : 236

experiment 6 : memcpy with buffer size 261
ellapsed CPU cycles for slow_memcpy : 3190
ellapsed CPU cycles for fast_memcpy : 246

experiment 7 : memcpy with buffer size 517
ellapsed CPU cycles for slow_memcpy : 6400
ellapsed CPU cycles for fast_memcpy : 308

experiment 8 : memcpy with buffer size 1029
ellapsed CPU cycles for slow_memcpy : 12156
ellapsed CPU cycles for fast_memcpy : 534

experiment 9 : memcpy with buffer size 2053
ellapsed CPU cycles for slow_memcpy : 25008
ellapsed CPU cycles for fast_memcpy : 616

experiment 10 : memcpy with buffer size 4101
ellapsed CPU cycles for slow_memcpy : 45972
ellapsed CPU cycles for fast_memcpy : 1568

thanks for helping my experiment!
flag : [REDACTED]
[*] Closed connection to pwnable.kr port 10014
```

## 3. References

[^gfg-flynns-taxonomy]: [GeeksforGeeks - Flynn's Taxonomy](https://www.geeksforgeeks.org/computer-organization-architecture/computer-architecture-flynns-taxonomy/)  
[^intel-v1]: [Intel® 64 and IA-32 Architectures Software Developer’s Manual - Volume 1: Basic Architecture](https://cdrdv2.intel.com/v1/dl/getContent/671436)  
[^intel-v2]: [Intel® 64 and IA-32 Architectures Software Developer’s Manual - Volume 2 (2A, 2B, 2C, & 2D): Instruction Set Reference, A-Z](https://cdrdv2.intel.com/v1/dl/getContent/671110)
[^glibc-malloc]: [The GNU C Library - malloc/malloc.c](https://sourceware.org/git?p=glibc.git;a=blob_plain;f=malloc/malloc.c;hb=HEAD)
[^glibc-malloc-size]: [The GNU C Library - sysdeps/generic/malloc-size.h](https://sourceware.org/git?p=glibc.git;a=blob_plain;f=sysdeps/generic/malloc-size.h;hb=HEAD)
[^glibc-wiki-malloc]: [The GNU C Library Wiki - MallocInternals](https://sourceware.org/glibc/wiki/MallocInternals)
