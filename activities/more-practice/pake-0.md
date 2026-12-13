# PAKE-0

## Intro
PAKE-0 is a convenient pedagogical protocol for password-based authentication.
More information on PAKE-0 can be found in [Session 4](../../slides/session4.pdf).
We present a slight variation that makes CPSA analysis more convenient.

## PAKE-0 Specification

Suppose that both A and B have a *secret* password **pw**.

1. **A -> B:** N_a
2. **B -> A:** N_b
3. **A -> B:** h(pw, Alice, Bob, N_a, N_b)
4. **B -> A:** h(h(h(pw, Alice, Bob, N_a, N_b)), h(pw, Alice, Bob, N_a, N_b))

For convenience you can define a macro to make exchanges 3 and 4 simpler:
```
(defmacro (k a b na nb)
    h(pw, Alice, Bob, N_a, N_b))
```