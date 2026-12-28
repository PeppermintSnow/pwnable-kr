# cmd2
**Tier**: toddlers-bottle  
**Points:** 9pts  
**Vulnerability:** [CWE-184: Incomplete List of Disallowed Inputs](https://cwe.mitre.org/data/definitions/184.html)  
**Concepts:** PATH Environment Variable, Shell Built-ins, Input Redirection  
**Date:** 2026-12-28

> Daddy bought me a system command shell.  
> but he put some filters to prevent me from playing with it without his permission...  
> but I wanna play anytime I want!  
> [cmd2 - pwnable.kr](https://pwnable.kr/play/43)

## 1. Recon

Similar to the previous `cmd1` challenge, `cmd2` follows the same flow, but with
more restrictions.

```c 
int filter(char* cmd) {
	int r = 0;
	r += strstr(cmd, "=") != 0;
	r += strstr(cmd, "PATH") != 0;
	r += strstr(cmd, "export") != 0;
	r += strstr(cmd, "/") != 0;
	r += strstr(cmd, "`") != 0;
	r += strstr(cmd, "flag") != 0;
	return r;
}

extern char** environ;
void delete_env() {
	char** p;
	for (p = environ; *p; p++)
        memset(*p, 0, strlen(*p));
}

int main(int argc, char* argv[], char** envp) {
	delete_env();
	putenv("PATH=/no_command_execution_until_you_become_a_hacker");
	if (filter(argv[1])) return 0;
	printf("%s\n", argv[1]);
	setregid(getegid(), getegid());
	system(argv[1]);
	return 0;
}
```

This time, it deletes all environment variables as seen in the `delete_env` 
function, and adds more restricted keywords in the `filter` function.

## 2. Exploit

Since the `/` character is now prohibited, we can no longer use the previous
solution's `/bin/cat` method. As such, we will rely solely on shell built-ins
along with input redirection.

While there are other methods to solve this, this approach will make use of the 
`read` and `echo` built-in utilities. Although `echo` is not explicitly stated 
as a built-in utility in the POSIX.1-2024 specification, it is often shipped as
a built-in command in modern shells alongside the `read` 
utility[^posix-xcu-1-6].

The `read` utility reads a single line from the standard input into a 
shell variable[^posix-xcu-read]. When paired with input redirection, we can 
have the `system` call read the `flag` file's contents into a shell 
variable[^posix-xcu-2-7-1]. Since we can't type `flag` as-is due to the 
program's restrictions, we escape one of the characters (i.e., `fla\g`) so as
to avoid triggering the filter, while still preserving the correct filename.
Note that we can't use pattern matching like we did for `cmd1` (i.e., `fla?`)
because expansions are not performed on redirection targets[^posix-xcu-2-7].

```bash 
$ read x < fla\g
```

Finally, once the `read` utility succeeds, we chain it with the `echo` command
printing our shell variable through an AND list to ensure that it only attempts
to print if `read` succeeds[^posix-xcu-2-9-3-3].

```bash 
$ read x < fla\g && echo $x
```

With the command crafted, we pass it as an argument to the program using single 
quotes so the shell doesn't prematurely expand `$x`[^posix-xcu-2-2-2]. 

Thus, we capture the flag like so:
```bash 
$ socat STDIO,raw,echo=0,opost,onlcr TCP:pwnable.kr:10013
=================================================================================
  [ CMD2 Shell ]
  Daddy bought me a system command shell.
  but he put some filters to prevent me from playing with it without his permission...
  but I wanna play anytime I want!

  ※ You got 500s in /bin/sh. Good luck.
  ※ Available: python3
  ※ Interactive terminal available: vim-tiny nano
=================================================================================
$ ./cmd2 'read x < fla\g && echo $x'
read x < fla\g && echo $x
[REDACTED]
```

## 3. References

[^posix-xcu-1-6]: [POSIX.1-2024 XCU - Section 1.6: Built-In Utilities](https://pubs.opengroup.org/onlinepubs/9799919799/utilities/V3_chap01.html#tagtcjh_13)  
[^posix-xcu-2-2-2]: [POSIX.1-2024 XCU - Section 2.2.2: Single-Quotes](https://pubs.opengroup.org/onlinepubs/9799919799/utilities/V3_chap02.html#tag_19_02_02)  
[^posix-xcu-2-7]: [POSIX.1-2024 XCU - Section 2.7: Redirection](https://pubs.opengroup.org/onlinepubs/9799919799/utilities/V3_chap02.html#tag_19_07)  
[^posix-xcu-2-7-1]: [POSIX.1-2024 XCU - Section 2.7.1: Redirecting Input](https://pubs.opengroup.org/onlinepubs/9799919799/utilities/V3_chap02.html#tag_19_07_01)  
[^posix-xcu-2-9-3-3]: [POSIX.1-2024 XCU - Section 2.9.3.3: AND Lists](https://pubs.opengroup.org/onlinepubs/9799919799/utilities/V3_chap02.html#tag_19_09_03_06)  
[^posix-xcu-read]: [POSIX.1-2024 XCU - read](https://pubs.opengroup.org/onlinepubs/9799919799/utilities/read.html)  
