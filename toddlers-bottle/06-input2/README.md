# input2
**Tier**: toddlers-bottle  
**Points:** 10pts  
**Vulnerability:** N/A  
**Concepts:** Argument Vector, File Descriptors, File I/O, TCP Sockets  
**Date:** 2026-12-04

> Mom? how can I pass my input to a computer program?  
> [input2 - pwnable.kr](https://pwnable.kr/play/19)

## 1. Recon

The source code (`input2.c`) consists of conditional statements checking for 
equality between fixed values and input supplied through different means. As 
such, no hidden vulnerability exists as the intention of the program is to test
one's knowledge in terms of passing input.

```c 
int main(int argc, char* argv[], char* envp[]){
    printf("Welcome to pwnable.kr\n");
    printf("Let's see if you know how to give input to program\n");
    printf("Just give me correct inputs then you will get the flag :)\n");

    // argv
    // ...
    printf("Stage 1 clear!\n");	

    // stdio
    // ...
    printf("Stage 2 clear!\n");

    // env
    // ...
    printf("Stage 3 clear!\n");

    // file
    // ...
    printf("Stage 4 clear!\n");	

    // network
    // ...
    printf("Stage 5 clear!\n");

    // here's your flag
    setregid(getegid(), getegid());
    system("/bin/cat flag");	
    return 0;
}
```

As seen above, the program is segmented in five stages, each reading input data
through different means.

## 2. Exploit

Since the challenge requires input from different methods, keeping track of many
commands will surely be a hassle. To keep things manageable, we will write an 
exploit script in Python, along with its library `pwntools`.

### 2.1. Stage 1

```c
// argv
if (argc != 100) return 0;
if (strcmp(argv['A'],"\x00")) return 0;
if (strcmp(argv['B'],"\x20\x0a\x0d")) return 0;
printf("Stage 1 clear!\n");	
```

Stage 1 reads from the argument vector `argv`. In C, command line arguments
may be supplied to a program through the `main` function's `argc` and `argv`
parameters, corresponding to the argument count and the argument vector, 
respectively[^gfg-cl-args].

To pass this stage, we must meet the following requirements:  
1. Argument count (`argc`) must be 100
2. Argument vector (`argv`) at index 65 (ASCII `A` in decimal) must contain 
   the byte `00`
3. Argument vector (`argv`) at index 66 (ASCII `B` in decimal) must contain
   the bytes `20 0a 0d`

As such, we start by defining the `argv` variable in our Python script.

```python 
# stage 1; argv
argv = [b"A"] * 100
argv[0] = b"./input2"
argv[65] = b"\x00"
argv[66] = b"\x20\x0a\x0d"
```

We define `argv[0]` as the relative path to the binary `input2` because the
function we'll be using later interprets `argv[0]` as the 
executable[^pwn-process].

### 2.2. Stage 2

```c 
    // stdio
    char buf[4];
    read(0, buf, 4);
    if (memcmp(buf, "\x00\x0a\x00\xff", 4)) return 0;
    read(2, buf, 4);
    if (memcmp(buf, "\x00\x0a\x02\xff", 4)) return 0;
    printf("Stage 2 clear!\n");
```

Stage 2 reads from the standard streams. The first parameter of the `read` 
function used in the snippet is the file descriptor[^man-read]. We can see that
the program invokes `read` twice on file descriptors `0` and `2`, which 
correspond to the standard input and the standard error, respectively.

In this stage, we must meet the following requirements:  
1. Standard input must contain the bytes `00 0a 00 ff`
2. Standard error must contain the bytes `00 0a 02 ff`

With that said, we instantiate pipes for the two streams:

```python 
# stage 2; stdio
stdin_r, stdin_w = os.pipe()
stderr_r, stderr_w = os.pipe()
os.write(stdin_w, b"\x00\x0a\x00\xff")
os.write(stderr_w, b"\x00\x0a\x02\xff")
os.close(stdin_w)
os.close(stderr_w)
```

Python's `os.pipe` returns a pair of file descriptors `(r, w)` used for read
and write operations, respectively[^gfg-os-pipe]. Basically, invoking `os.pipe`
creates a new stream that we can pass to the process later as its standard 
streams. In the code snippet, we write the required bytes as listed in the 
aforementioned requirements, then close the write-end of the pipe so it does
not linger unnecessarily.

### 2.3. Stage 3

```c 
    // env
    if (strcmp("\xca\xfe\xba\xbe", getenv("\xde\xad\xbe\xef"))) return 0;
    printf("Stage 3 clear!\n");
```

Stage 3 reads from the environment through `getenv`. Here, we see that it 
retrieves the value of the environment variable `\xde\xad\xbe\xef`, and
expects it to contain `\xca\fe\ba\be`.

Therefore, this stage has one simple requirement:  
1. Environment variable `\xde\xad\xbe\xef` must contain `\xca\xfe\xba\xbe`

As such, we define the environment as a key-value pair in Python:

```python 
# stage 3; env
env = {b"\xde\xad\xbe\xef": b"\xca\xfe\xba\xbe"}
```

This dictionary will be passed to the process as its environment.

### 2.4. Stage 4

```c 
    // file
    FILE* fp = fopen("\x0a", "r");
    if (!fp) return 0;
    if (fread(buf, 4, 1, fp) != 1) return 0;
    if (memcmp(buf, "\x00\x00\x00\x00", 4)) return 0;
    fclose(fp);
    printf("Stage 4 clear!\n");	
```

Stage 4 opens a file named `\x0a` and reads four bytes of data, expecting it
to contain `\x00\x00\x00\x00`. 

In this case, the following requirements are:  
1. There must be a file named `\x0a` in the same directory as the binary  
2. Said file must have its first four bytes be null bytes (`00`)

With that said, we use Python's `open` and `write` utilities similar to how we 
would in C:

```python
# stage 4; file
with open("\x0a", "wb") as f:
    f.write(b"\x00\x00\x00\x00")
```

In this snippet, we create a file named `\x0a` and write the four null bytes 
inside.

### 2.5. Stage 5

```c 
    // network
    // opening a socket
    int sd, cd;
    struct sockaddr_in saddr, caddr;
    sd = socket(AF_INET, SOCK_STREAM, 0);
    if (sd == -1) {
        printf("socket error, tell admin\n");
        return 0;
    }

    // interface and port binding
    saddr.sin_family = AF_INET;
    saddr.sin_addr.s_addr = INADDR_ANY;
    saddr.sin_port = htons( atoi(argv['C']) );
    if (bind(sd, (struct sockaddr*)&saddr, sizeof(saddr)) < 0) {
        printf("bind error, use another port\n");
        return 1;
    }

    // listen to interface
    listen(sd, 1);

    // block until an incoming connection arrives
    int c = sizeof(struct sockaddr_in);
    cd = accept(sd, (struct sockaddr *)&caddr, (socklen_t*)&c);
    if (cd < 0) {
        printf("accept error, tell admin\n");
        return 0;
    }

    // receive four bytes of data from the connection
    if (recv(cd, buf, 4, 0) != 4) return 0;
    if (memcmp(buf, "\xde\xad\xbe\xef", 4)) return 0;
    printf("Stage 5 clear!\n");
```

Stage 5 reads input from the network. The code snippet above mostly consists of
boilerplate code, which I annotated for readability's sake. One of the key 
details here is the definition of `saddr.sin_addr.s_addr` and `saddr.sin_port`:

```c 
    saddr.sin_addr.s_addr = INADDR_ANY;
    saddr.sin_port = htons( atoi(argv['C']) );
```

As seen here, the internet address (`saddr.sin_addr.s_addr`) is set to 
`INADDR_ANY`, which is a wildcard (`0.0.0.0`). Furthermore, the port 
(`saddr.sin_port`) uses the value of `argv['C']` as an integer[^man-ip].

Once the server starts listening to the interface, the `accept` function blocks
execution until an incoming connection arrives[^man-accept]. Once a connection 
arrives, it reads four bytes of data from its buffer, and expects it to contain 
the bytes `de ad be ef`.

With all these details in mind, we list the following requirements:
1. Argument vector (`argv`) at index 67 (ASCII `C` in decimal) must contain 
   an unused port number
2. A raw TCP connection must send the bytes `de ad be ef` to the address of the
   server (`0.0.0.0`) at the same port used for `argv[67]`.

We add the following to our exploit script:

```python 
# stage 5; network
argv[67] = b"8000"
```

Here, we use port `8000` as the server port, which we will later use to connect 
to.

### 2.6. Process Execution

With all the preliminaries in place, we add the final piece to our exploit 
script:

```python 
# process execution
p = process(argv, env=env, stdout=1 , stdin=stdin_r, stderr=stderr_r)
os.close(stdin_r)
os.close(stderr_r)

time.sleep(3)
r = remote("127.0.0.1", 8000)
r.send(b"\xde\xad\xbe\xef")

p.close()
```

As mentioned in the previous sections, we pass `argv`, `env`, and the two 
streams we instantiated to the process. Additionally, we set the process' 
`stdout` to `1` so it prints its output directly on our terminal. Following 
that, we invoke `os.close` on the two streams for cleanup purposes.

Since the program runs a server in stage 5, we must send its expected input 
during runtime. Therefore, we invoke `time.sleep(3)` to give the program enough
time to open the socket, then we establish connection with the loopback address
`127.0.0.1` at port `8000`. Finally, we send the bytes `de ad be ef` to the 
connection to satisfy the requirements of stage 5.

The full exploit script can be found at [exploit.py](./exploit.py).

### 2.7. Capturing the flag

To capture the flag, we can hop into the server, run its python shell, and paste
our exploit script:

```bash 
$ socat STDIO,raw,echo=0,opost,onlcr TCP:pwnable.kr:10006
=====================================================================================
  [ Input2 Shell ]
  Mom? how can I pass my input to a computer program?

  ※ You got 500s in /bin/bash. Good luck.
  ※ Available: python2 python3 pwntools
  ※ Interactive terminal available: vim-tiny nano
=====================================================================================
input2@7b4af708d0ca:/tmp/tmp.Gbcr1uHsAr$ python3
Python 3.10.12 (main, Aug 31 2026, 10:18:17) [GCC 11.4.0] on linux
Type "help", "copyright", "credits" or "license" for more information.
>>> import os
>>> from pwn import *
>>>
>>> # stage 1; argv
>>> argv = [b"A"] * 100
>>> argv[0] = b"./input2"
>>> argv[65] = b"\x00"
>>> argv[66] = b"\x20\x0a\x0d"
>>>
>>> # stage 2; stdio
>>> stdin_r, stdin_w = os.pipe()
>>> stderr_r, stderr_w = os.pipe()
>>> os.write(stdin_w, b"\x00\x0a\x00\xff")
>>> os.write(stderr_w, b"\x00\x0a\x02\xff")
>>> os.close(stdin_w)
>>> os.close(stderr_w)
>>>
>>> # stage 3; env
>>> env = {b"\xde\xad\xbe\xef": b"\xca\xfe\xba\xbe"}
>>>
>>> # stage 4; file
>>> with open("\x0a", "wb") as f:
...     f.write(b"\x00\x00\x00\x00")
...
>>> # stage 5; network
>>> argv[67] = b"8000"
>>>
>>> # process execution
>>> p = process(argv, env=env, stdout=1 , stdin=stdin_r, stderr=stderr_r)
[x] Starting local process './input2'
Welcome to pwnable.kr
Let's see if you know how to give input to program
Just give me correct inputs then you will get the flag :)
Stage 1 clear!
Stage 2 clear!
Stage 3 clear!
Stage 4 clear!
[+] Starting local process './input2': pid 94
>>> os.close(stdin_r)
>>> os.close(stderr_r)
>>>
>>> time.sleep(3)
>>> r = remote("127.0.0.1", 8000)
[x] Opening connection to 127.0.0.1 on port 8000
[x] Opening connection to 127.0.0.1 on port 8000: Trying 127.0.0.1
[+] Opening connection to 127.0.0.1 on port 8000: Done
>>> r.send(b"\xde\xad\xbe\xef")
>>>
>>> p.close()
Stage 5 clear!
[*] Stopped process './input2' (pid 94)
>>> [REDACTED]
```

## 3. References

[^gfg-cl-args]: [GeeksForGeeks - Command Line Arguments in C](https://www.geeksforgeeks.org/cpp/command-line-arguments-in-c-cpp/)  
[^gfg-os-pipe]: [GeeksForGeeks - Python | os.pipe() method](https://www.geeksforgeeks.org/python/python-os-pipe-method/)  
[^man-accept]: [Linux man page - accept(2)](https://linux.die.net/man/2/accept)  
[^man-ip]: [Linux man page - ip(7)](https://linux.die.net/man/7/ip)  
[^man-read]: [Linux man page - read(2)](https://linux.die.net/man/2/read)  
[^pwn-process]: [Pwntools - Processes](https://docs.pwntools.com/en/stable/tubes/processes.html)
