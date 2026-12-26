# mistake
**Tier**: toddlers-bottle  
**Points:** 4pts  
**Vulnerability:** [CWE-783: Operator Precedence Logic Error](https://cwe.mitre.org/data/definitions/783.html)  
**Concepts:** Operator Precedence  
**Date:** 2026-12-26

> We all make mistakes, let's move on.  
> (don't take this too seriously, no fancy hacking skill is required at all)  
> This task is based on real event  
> [mistake - pwnable.kr](https://pwnable.kr/play/25)

## 1. Recon

The source code (`mistake.c`) reads a password from a file descriptor, then 
requires an input which results in the same password once XOR'ed.

```c 
#define PW_LEN 10
#define XORKEY 1

void xor(char* s, int len) {
    for(int i = 0; i < len; i++)
        s[i] ^= XORKEY;
}

int main(int argc, char* argv[]) {
    int fd;
    if (fd = open("/home/mistake/password", O_RDONLY, 0400) < 0) {
        // fail; read error
    }

    printf("do not bruteforce...\n");
    sleep(time(0)%20);

    char pw_buf[PW_LEN+1];
    int len;
    if (!(len = read(fd,pw_buf, PW_LEN) > 0)) {
        // fail; read error
    }

    char pw_buf2[PW_LEN+1];
    printf("input password : ");
    scanf("%10s", pw_buf2);

    // xor your input
    xor(pw_buf2, 10);

    if (!strncmp(pw_buf, pw_buf2, PW_LEN)) {
        // success
    } else {
        // fail
    }
}
```

As seen in the simplified code snippet, the program is *supposed* to do the 
following:

1. Invoke the `open` function to retrieve the file descriptor of the file in 
   `/home/mistake/password`[^man-open].  
2. Read the file descriptor's contents into a buffer, treating it as a password.  
3. Ask the user for the password.  
4. XOR the input with `1`, and compare the result with the original password.

However, looking closely at the first if-statement. An operator precedence logic
error can be observed.

```c 
    // ...
	if (fd = open("/home/mistake/password", O_RDONLY, 0400) < 0) {
        // ...
    }
    // ...
```

One would assume that the developer's intent was to assign the return value of 
function `open` to the variable `fd`, and check if it is less than `0`. But due
to how it was written, it instead assigns the result of the inequality operation
between the return value of `open` and the literal value `0`.

```c 
// -- incorrect --
if (fd = open("/home/mistake/password", O_RDONLY, 0400) < 0) {}

// translates to...
fd = open("/home/mistake/password", O_RDONLY, 0400) < 0
if (fd) {}

// -- correct --
if ((fd = open("/home/mistake/password", O_RDONLY, 0400)) < 0) {}

// roughly translates to...
fd = open("/home/mistake/password", O_RDONLY, 0400);
if (fd < 0) {}
```

The code snippet above demonstrates how the mistake is interpreted. With this
in mind, we deduce that `fd` becomes `0` upon successfully opening the password
file. Recall that in UNIX systems, the file descriptor `0` refers to the 
standard input[^posix-xbd-3-141]. 

Following this check, it reads the first 10 bytes of the file descriptor into 
the buffer. Since the variable `fd` is `0` at this point of execution, that 
would mean that the password is the first 10 characters in the standard input.

Hence, we conclude that we must populate the standard input with a string split
into two sections.

```
1  2  3  4  5  6  7  8  9  10 | 11  12  13  14  15  16  17  18  19  20 
----------------------------- | --------------------------------------
      Original Password       |       String that results in the 
                              |         password once 1-XOR'ed
```

Where the first 10 characters is the original password, and the latter 10 is 
the string to XOR.

As a sidenote, the second if-statement also carries the same operator 
precedence error, but it does not really do anything relevant to our exploit.

## 2. Exploit

For simplicity's sake, let us use the string `0000000000` as the password. Since
XORing a byte flips its least significant bit, we need the opposite of our string
`0000000000`, which is `1111111111`. Since this is evaluated in ASCII, `0` 
translates to `0x30`, while `1` translates to `0x31`.

Checking this manually: `0x31` `XOR` `0x01` is `0x30`, and applying that on 
each byte yields `0000000000` in ASCII. 

Therefore, the string inside standard input should be `00000000001111111111`.

Lastly, the program invokes `sleep(time(0) % 20)` before executing continuously,
which means that we have to wait for that amount of time so that `ncat` does not
terminate without printing the output. To do this, we make use of command groups
so that we can pipe our `echo` to the server, while waiting for a given amount
of time[^posix-xcu-2-9-4-1].

Since the modulo of `n` and `20` is between `0` and `19`, it is best to sleep 
for 19 seconds to prevent early EOF.

As such, we capture the flag by invoking:
```bash
$ { echo "00000000001111111111"; sleep 19; } | ncat pwnable.kr 10008
do not bruteforce...
input password : Password OK
[REDACTED]
```

## 3. References

[^man-open]: [open(3) - Linux man page](https://linux.die.net/man/3/open)  
[^posix-xbd-3-141]: [POSIX.1-2024 XBD - Section 3.141: File Descriptor](https://pubs.opengroup.org/onlinepubs/9799919799/xbd.html#tag_03_141)  
[^posix-xcu-2-9-4-1]: [POSIX.1-2024 XCU - Section 2.9.4.1: Grouping Commands](https://pubs.opengroup.org/onlinepubs/9799919799/utilities/V3_chap02.html#tag_19_09_04_01)  
