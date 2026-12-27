# blackjack
**Tier**: toddlers-bottle  
**Points:** 1pt  
**Vulnerability:** [CWE-1284: Improper Validation of Specified Quantity in Input](https://cwe.mitre.org/data/definitions/1284.html)  
**Concepts:** Improper Input Validation  
**Date:** 2026-12-27

> Hey! check out this C implementation of blackjack game!  
> I found it online  
> * http://cboard.cprogramming.com/c-programming/114023-simple-blackjack-program.html  
>   
> I like to give my flags to millionares.  
> how much money you got?  
> [blackjack - pwnable.kr](https://pwnable.kr/play/34)

## 1. Recon

The challenge requires us to capture the flag by playing blackjack.

```c
// ...
int cash = 500;
// ...
int betting() {
    printf("\n\nEnter Bet: $");
    scanf("%d", &bet);

    // If player tries to bet more money than player has
    if (bet > cash) {
        printf("\nYou cannot bet more money than you have.");
        printf("\nEnter Bet: ");
        scanf("%d", &bet);
        return bet;
    } else {
        return bet;
    } 
}

void cash_test() {
    if (cash <= 0) {
        // fail; restart game
    }
    if (cash > 1000000) {
        // success; print flag
    }
}
// ...
```

The snippet above is a summarized view of the interesting points of the source
code (`blackjack.c`). The game starts with 500 cash, and the winning condition
is to reach 1,000,000 cash. While this is achievable, doing so would require 
extensive luck and effort.

Pay attention to the `betting` function; the primary bug here is that it never 
checks for negative values. This means the player can bet any amount as long
as it sits below their current cash value. However, another bug worth mentioning
is that it never revalidates the new bet in the first place, meaning the player
can bet any amount after being rejected once.

Stating the obvious, losing the round subtracts the bet from the player's cash,
while winning adds the bet instead. Since the `betting` function returns a 
signed integer, that means we can bet negative amounts which wouldn't be
rejected by the program. 

Recall that in basic arithmetic, a positive number minus a negative number 
results in a positive number. Therefore, betting a negative amount in this case 
would guarantee our win.

## 2. Exploit

The exploit here is very straightforward. Simply enter `-1000000` when asked 
for the betting amount, and hope that we lose the round.

```bash
$ ncat pwnable.kr 10010

Enter 1 to Begin the Greatest Game Ever Played.
Enter 2 to See a Complete Listing of Rules.
Enter 3 to Exit Game. (Not Recommended)
Choice: 1

Cash: $500
-------
|H    |
|  A  |
|    H|
-------

Your Total is 11

The Dealer Has a Total of 3

Enter Bet: $-1000000


Would You Like to Hit or Stay?
Please Enter H to Hit or S to Stay.
S

You Have Chosen to Stay at 11. Wise Decision!

The Dealer Has a Total of 5
The Dealer Has a Total of 7
The Dealer Has a Total of 9
The Dealer Has a Total of 11
The Dealer Has a Total of 13
The Dealer Has a Total of 15
The Dealer Has a Total of 17
Dealer Has the Better Hand. You Lose.

You have 0 Wins and 1 Losses. Awesome!

Would You Like To Play Again?
Please Enter Y for Yes or N for No
```

Since 500 - (-1,000,000) = 1,000,500, we've already won. Thus, we capture the
flag by playing again, which invokes the `cash_test` function and prints out
our flag.

```bash
[REDACTED]


Cash: $1000500
-------
|C    |
|  K  |
|    C|
-------

Your Total is 10

The Dealer Has a Total of 10

Enter Bet: $
```
