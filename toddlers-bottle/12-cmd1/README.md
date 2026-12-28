# cmd1
**Tier**: toddlers-bottle  
**Points:** 1pt  
**Vulnerability:** [CWE-184: Incomplete List of Disallowed Inputs](https://cwe.mitre.org/data/definitions/184.html)  
**Concepts:** PATH Environment Variable, Shell Pattern Matching  
**Date:** 2026-12-28

> Mommy! what is PATH environment in Linux?  
> [cmd1 - pwnable.kr](https://pwnable.kr/play/42)

## 1. Recon

The source code (`cmd1.c`) overwrites the `PATH` environment variable to a 
non-existing directory, and gives us a chance to execute a command, given a few
restricted keywords.

```c 
int filter(char* cmd) {
	int r = 0;
	r += strstr(cmd, "flag") != 0;
	r += strstr(cmd, "sh") != 0;
	r += strstr(cmd, "tmp") != 0;
	return r;
}
int main(int argc, char* argv[], char** envp) {
	putenv("PATH=/thankyouverymuch");
	if (filter(argv[1])) return 0;
	setregid(getegid(), getegid());
	system(argv[1]);
	return 0;
}
```

As seen above, it sets our `PATH` to `/thankyouverymuch`, and checks if the
command we provided contains the keywords `flag`, `sh`, or `tmp`. Should it 
contain any of the listed keywords, the program terminates early without 
executing our command.

In UNIX, the `PATH` variable is a collection of paths in which an executable is
searched for when invoked[^posix-xbd-8-3]. For example, essential user command 
binaries such as `ls`, `cp`, `mv`, and `rm` can be found under the `/bin` 
directory. By including `/bin` in the `PATH` variable, the user may directly 
invoke the name of the command (i.e. `ls`), instead of invoking its absolute 
path (i.e. `/bin/ls`).

Since this challenge sets the `PATH` to a non-existent directory, invoking 
commands in the way we usually do would result in a "Command not found" error.

## 2. Exploit

First of all, we must keep the three restricted keywords in mind:  
1. `flag`
2. `sh`
3. `tmp`

If we were to include even one of these in our command, we would immediately 
fail. Therefore, a couple of workarounds are in order.

Since the program gives us sufficient permissions, we could simply use `cat`
to view the contents of the `flag` file.

Now, since we can't just use `cat` due to the `PATH` constraint, we instead 
invoke its absolute path, which is `/bin/cat`.

Since `flag` is a prohibited keyword, we make use of the pattern matching 
notation. In UNIX, the `?` character acts as a single-character 
wildcard[^posix-xcu-2-14-1]. Therefore, instead of using `flag`, we can instead
write it as `fla?`, which the shell resolves to `flag` upon execution. This way,
we avoid the program's filters.

As such, we capture the flag like so:
```bash
$ socat STDIO,raw,echo=0,opost,onlcr TCP:pwnable.kr:10012
=================================================================================
  [ CMD1 Shell ]
  Mommy! what is PATH environment in Linux?

  ※ You got 500s in /bin/sh. Good luck.
  ※ Available: python3
  ※ Interactive terminal available: vim-tiny nano
=================================================================================
$ ./cmd1 "/bin/cat fla?"
[REDACTED]
```

## 3. References

[^posix-xbd-8-3]: [POSIX.1-2024 XBD - Section 8.3: Other Environment Variables](https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap08.html#tag_08_03)  
[^posix-xcu-2-14-1]: [POSIX.1-2024 XCU - Section 2.14.1: Patterns Matching a Single Character](https://pubs.opengroup.org/onlinepubs/9799919799/utilities/V3_chap02.html#tag_19_14_01)  
