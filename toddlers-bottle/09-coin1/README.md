# coin1
**Tier**: toddlers-bottle  
**Points:** 5pts  
**Vulnerability:** N/A  
**Concepts:** Binary Search  
**Date:** 2026-12-27

> Mommy, I wanna play a game!  
> [coin1 - pwnable.kr](https://pwnable.kr/play/32)

## 1. Recon

This challenge does not provide any binary or source code. Instead, we are meant
to use Netcat at pwnable.kr:10009.

```bash
$ ncat pwnable.kr 10009
        ---------------------------------------------------
        -              Shall we play a game?              -
        ---------------------------------------------------

        You have given some gold coins in your hand
        however, there is one counterfeit coin among them
        counterfeit coin looks exactly same as real coin
        however, its weight is different from real one
        real coin weighs 10, counterfeit coin weighes 9
        help me to find the counterfeit coin with a scale
        if you find 100 counterfeit coins, you will get reward :)
        FYI, you have 500 seconds.

        - How to play -
        1. you get a number of coins (N) and number of chances (C)
        2. then you specify a set of index numbers of coins to be weighed
        3. you get the weight information
        4. 2~3 repeats C time, then you give the answer

        - Example -
        [Server] N=4 C=2        # find counterfeit among 4 coins with 2 trial
        [Client] 0 1            # weigh first and second coin
        [Server] 20             # scale result : 20
        [Client] 3              # weigh fourth coin
        [Server] 10             # scale result : 10
        [Client] 2              # counterfeit coin is third!
        [Server] Correct!

        - Ready? starting in 3 sec... -

N=853 C=10
```

Upon connecting, we are met with the conditions to capture the flag. The gist
is that we are given N coins and C chances, where a single counterfeit coin 
is mixed in the set of N coins. We can query the sum of the weights of coins by 
entering their indices separated by whitespace, and we are given C chances to 
do so. Real coins weigh 10 units, while the counterfeit coin weighs 9.

For example, given N=10 and C=4, where the counterfeit coin is 7, we query as
follows:

```bash
Client: 1 2 3 4 5 
Server: 50

Client: 6 7 8
Server: 29

Client: 6 7
Server: 19

Client: 7
Server: Correct!
```

Seems easy enough, but the catch is that we have to solve 100 of these problems
under 500 seconds, where N is likely to be more than a hundred. It goes without
saying, we must solve this programmatically if we want to finish under the time
limit.

## 2. Exploit

For this challenge, Python's `pwntools` library will be used. Since we are only
given limited chances to query the weights of the coins, an efficient algorithm
that does not waste queries must be utilized. In this case, we can apply the
binary search algorithm to avoid wasting queries.

```python 
from pwn import *

# connect and flush instructions
io = remote("pwnable.kr", 10009)
io.recv()
```

To start, we establish a remote connection to the server, and flush the initial
wall of text shown in the earlier snippet.

```python 
def bsearch(coins, chances):
    low = 0
    high = coins

    counterfeit = -1

    while counterfeit == -1:
        mid = low + (high - low) // 2

        # base case; one number left or ran out of chances
        if low == high or chances == 0:
            counterfeit = high
            break

        # query numbers from low to mid
        buf = " ".join([str(i) for i in range(low, mid + 1)]) + "\n"
        io.send(buf.encode("utf-8"))
        weight = int(io.recvline().decode("utf-8"))

        print(f"{low}\t{mid}\t{high}\t{weight}\t{chances}")

        # not divisible by 10: ignore right; ignore left otherwise
        if weight % 10:
            high = mid
        else:
            low = mid + 1

        chances -= 1

    # drain remaining chances
    while chances > 0:
        io.send(b"0\n")
        io.recv()
        print(f"--\t--\t--\t--\t{chances}")
        chances -= 1

    return counterfeit
```

Next, we define a function `bsearch`, which accepts the `coins` and `chances` as
parameters. This iterative binary search algorithm is based on 
[GeeksforGeeks](https://www.geeksforgeeks.org/dsa/binary-search/)'s guide, 
tailored to this challenge's needs[^gfg-binary-search].

Differing from the traditional binary search, this implementation takes the 
remainder of the returned weights modulo 10. If the weights divided by 10 leave
a remainder, then we ignore the right side of the set, otherwise, ignore the 
left side. The algorithm performs this repeatedly until we either run out of 
chances or reach a single value, in both cases, it uses the `high` variable
as the answer.

Lastly, we drain the remaining chances before returning the answer to avoid
errors.

```python
solved = 0

while solved < 100:
    sleep(0.5)
    data = io.recv().decode("utf-8").split()

    print(" ".join(data))
    print("Low\tMid\tHigh\tWeight\tChances")

    # initial payload comes in the form of ["N=x", "C=y"]
    # subsequent payloads come in the form of ["Correct", "(z)", "N=x", "C=y"]
    if solved == 0:
        coins = int(data[0][2:])
        chances = int(data[1][2:])
    else:
        coins = int(data[2][2:])
        chances = int(data[3][2:])

    counterfeit = bsearch(coins, chances)
    print(f"Counterfeit: {counterfeit}\n")
    io.send(f"{counterfeit}\n".encode("utf-8"))
    solved += 1

print(io.recv().decode("utf-8"))
```

Finally, we extract the `coins` and `chances` from the server's response, then
invoke the earlier defined `bsearch` function with its respective parameters. 
We loop this a hundred times with a 0.5 second delay for each iteration to give
allowance for network latency.

Once invoked, we capture the flag like so:
```bash 
$ python exploit.py
[+] Opening connection to pwnable.kr on port 10009: Done
N=897 C=10
Low  Mid  High  Weight  Chances
0    448  897   4489    10
0    224  448   2249    9
0    112  224   1130    8
113  168  224   559     7
113  140  168   280     6
141  154  168   140     5
155  161  168   69      4
155  158  161   39      3
155  156  158   19      2
155  155  156   10      1
Counterfeit: 156

Correct! (0) N=153 C=8
Low  Mid  High  Weight  Chances
0    76   153   769     8
0    38   76    389     7
0    19   38    200     6
20   29   38    99      5
20   24   29    50      4
25   27   29    30      3
28   28   29    10      2
--   --   --    --      1
Counterfeit: 29

...

Correct! (97) N=943 C=10
Low  Mid  High  Weight  Chances
0    471  943   4719    10
0    235  471   2359    9
0    117  235   1180    8
118  176  235   589     7
118  147  176   300     6
148  162  176   150     5
163  169  176   70      4
170  173  176   40      3
174  175  176   20      2
--   --   --    --      1
Counterfeit: 176

Correct! (98) N=733 C=10
Low  Mid  High  Weight  Chances
0    366  733   3669    10
0    183  366   1839    9
0    91   183   919     8
0    45   91    460     7
46   68   91    230     6
69   80   91    119     5
69   74   80    59      4
69   71   74    29      3
69   70   71    19      2
69   69   70    10      1
Counterfeit: 70

Correct! (99)
Congrats! get your flag
[REDACTED]

[*] Closed connection to pwnable.kr port 10009
```

## 3. References

[^gfg-binary-search]: [GeeksForGeeks - Binary Search](https://www.geeksforgeeks.org/dsa/binary-search/)  
