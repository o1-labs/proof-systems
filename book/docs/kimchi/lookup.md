# LogUp in Kimchi

[LogUp](https://eprint.iacr.org/2022/1530.pdf) is an argument that some witness
values are part of a [lookup table](https://en.wikipedia.org/wiki/Lookup_table).
This document specifies how we integrate it in kimchi.

## Overview

We integrate LogUp in kimchi with the following features:

- we allow fixed-ahead-of-time linear combinations of columns of the queries we
  make
- we implemented different tables, like RangeCheck and XOR.
  <!-- This sentence must be changed if we update ../../../kimchi/src/circuits/lookup/tables/mod.rs -->
- we allow several lookups (or queries) to be performed within the same row
- zero-knowledgeness is added in a specific way (see later)

The following document explains the protocol in more detail

### Recap on the LogUp argument

The argument is about three vectors:

- $f$, the (secret) **query vector**, containing the witness values that the
  prover wants to prove are part of the lookup table.
- $t$, the (public) **lookup table**.
- $m$, the (secret) **multiplicities**, where $m_i$ is the number of times that
  the table entry $t_i$ is looked up in $f$.

All the elements of $f$ are in the lookup table $t$ if and only if there are
multiplicities $m$ for which the following rational functions of $X$ are equal:

$$
\sum_i \frac{1}{X + f_i} = \sum_i \frac{m_i}{X + t_i}
$$

If a value of $f$ is not in $t$, then the left side has a pole that the right
side does not have, whatever $m$ is. This relies on there being fewer queries
than the characteristic of the field, so that the poles of equal queries cannot
cancel each other.

For example, with:

- $f = \{5, 4, 1, 5\}$
- $t = \{1, 4, 5\}$

we have $m = \{1, 1, 2\}$, and both sides are equal to

$$
\frac{1}{X + 1} + \frac{1}{X + 4} + \frac{2}{X + 5}
$$

The equality is checked at a random challenge $\beta$. The prover must commit to
$f$, $t$ and $m$ before $\beta$ is sampled: a prover who knew $\beta$ could
solve for multiplicities that satisfy the equation with any $f$.

When a value appears several times in $t$, its queries can be counted on any of
the entries that hold it. The prover counts them all on the first.

> Note: This assumes that the lookup table is a single column. You will see in
> the next section how to address lookup tables with more than one column.

The equality can be proved with a running sum, by enforcing constraints on the
following accumulator:

- init: $\mathsf{acc}_0 = 0$
- final: $\mathsf{acc}_n = 0$
- for every $0 < i \leq n$:
  $$
  \mathsf{acc}_i = \mathsf{acc}_{i-1} + \frac{1}{\beta + f_{i-1}} - \frac{m_{i-1}}{\beta + t_{i-1}}
  $$

### Lookup tables

<!-- This sentence must be changed if we update ../../../kimchi/src/circuits/lookup/tables/mod.rs -->

Kimchi uses different lookup tables, including RangeCheck and XOR. The XOR table
for values of 1 bit is the following:

| l   | r   | o   |
| --- | --- | --- |
| 1   | 0   | 1   |
| 0   | 1   | 1   |
| 1   | 1   | 0   |
| 0   | 0   | 0   |

Whereas kimchi uses the XOR table for values of $4$ bits, which has $2^{8}$
entries.

Note: the $(0, 0, 0)$ **entry** is at the very end on purpose (as the table is
padded with it to the size of the domain).

### Querying the table

The LogUp paper handles a vector of lookups $f$ which we do not have. So the
first step is to create such a table from the witness columns (or registers). To
do this, we define the following objects:

- a **query** tells us what registers, in what order, and scaled by how much,
  are part of a query
- a **query selector** tells us which rows are using the query. It is pretty
  much the same as a gate selector.

Let's go over the first item in this section.

For example, the following **query** tells us that we want to check if
$r_0 \oplus r_2 = 2\cdot r_1$

|    l     |    r     |    o     |
| :------: | :------: | :------: |
| 1, $r_0$ | 1, $r_2$ | 2, $r_1$ |

$r_0$, $r_1$ and $r_2$ will be the result of the evaluation at $g^i$ of
respectively the wire polynomials $w_0$, $w_1$ and $w_2$. To perform vector
lookups (i.e. lookups over a list of values, not a single element), we use a
standard technique which consists of coining a combiner value $j$ and sum the
individual elements of the list using powers of this coin.

The accumulator for the lookup constraint will look like this at this point:

$$
\mathsf{acc}_i = \mathsf{acc}_{i-1} + \frac{1}{\color{green}\beta + j^0 \cdot 1 \cdot w_0(g^{i-1}) + j \cdot 1 \cdot w_2(g^{i-1}) + j^2 \cdot 2 \cdot w_1(g^{i-1})} - \frac{m_{i-1}}{\beta + t_{i-1}}
$$

Not all rows need to perform queries into a lookup table. We will use a query
selector in the next section to make the constraints work with this in mind.

### Query selector

The associated **query selector** tells us on which rows the query into the XOR
lookup table occurs.

| row | query selector |
| :-: | :------------: |
|  0  |       1        |
|  1  |       0        |

Both the (XOR) lookup table and the query are built-ins in kimchi. The query
selector is derived from the circuit at setup time.

With the selectors, the accumulator for the lookup constraint has the following
form:

$$
\mathsf{acc}_i = \mathsf{acc}_{i-1} + \frac{\mathsf{selector}}{\color{green}\mathsf{query}} - \frac{m_{i-1}}{\beta + t_{i-1}}
$$

A row without a query adds nothing to the sum, so it does not need a dummy
query.

### Supporting multiple queries

Since we would like to allow multiple table lookups per row, we define **queries
patterns**. A pattern is a list of up to $4$ queries that are made on the same
row, and each row uses at most one pattern.

For example, the `Xor` pattern makes the following $4$ queries into the XOR
table:

|    l     |    r     |      o      | -   |    l     |    r     |      o      | -   |    l     |    r     |      o      | -   |    l     |      r      |      o      |
| :------: | :------: | :---------: | --- | :------: | :------: | :---------: | --- | :------: | :------: | :---------: | --- | :------: | :---------: | :---------: |
| 1, $r_3$ | 1, $r_7$ | 1, $r_{11}$ | -   | 1, $r_4$ | 1, $r_8$ | 1, $r_{12}$ | -   | 1, $r_5$ | 1, $r_9$ | 1, $r_{13}$ | -   | 1, $r_6$ | 1, $r_{10}$ | 1, $r_{14}$ |

which you can understand as checking that

$$
\begin{aligned}
r_3 \oplus r_7 &= r_{11}\\
r_4 \oplus r_8 &= r_{12}\\
r_5 \oplus r_9 &= r_{13}\\
r_6 \oplus r_{10} &= r_{14}
\end{aligned}
$$

The reciprocals of a pattern's queries $q_1, \ldots, q_k$ are added up as a
single fraction:

$$
\sum_{l=1}^{k} \frac{1}{\beta + q_l} = \frac{\mathsf{num}}{\mathsf{den}}
\quad \text{where} \quad
\mathsf{den} = \prod_{l=1}^{k} (\beta + q_l), \quad
\mathsf{num} = \sum_{l=1}^{k} \prod_{l' \neq l} (\beta + q_{l'})
$$

and the fractions of the different patterns are combined using their selectors:

$$
\begin{aligned}
\mathsf{N} = &\ \mathsf{selector}_1 \cdot \mathsf{num}_1 + \mathsf{selector}_2 \cdot \mathsf{num}_2 + \ldots \\
\mathsf{D} = &\ 1 + \mathsf{selector}_1 \cdot (\mathsf{den}_1 - 1) + \mathsf{selector}_2 \cdot (\mathsf{den}_2 - 1) + \ldots
\end{aligned}
$$

On rows without queries, $\mathsf{N} = 0$ and $\mathsf{D} = 1$. Patterns with
fewer queries than others do not need padding.

In kimchi, the lookup selectors are not separate polynomials. The selector of
each pattern is the sum of the selectors of the gates that use it, which the
circuit already has.

### The constraint

Clearing the denominators, the constraint on each step of the accumulator is:

$$
\big( (\mathsf{acc}(g \cdot x) - \mathsf{acc}(x)) \cdot (\beta + t(x)) + m(x) \big) \cdot \mathsf{D}(x) - \mathsf{N}(x) \cdot (\beta + t(x)) = 0
$$

With $4$ queries per row, $\mathsf{D}$ has degree $5$ and the constraint has
degree $7$.

## The lookup table

The vector $t$ represents the **combined lookup table** (after its columns have
been combined with a joint combiner $j$). The **non-combined lookup table** is
fixed at setup time and derived based on the lookup tables used in the circuit.

- if it is smaller than the domain (of size $n$), then we can repeat the last
  entry enough times to make the table of size $n$.
- if it is larger than the domain, then we can either increase the domain or
  split the vector in two (or more) vectors.

## Zero-knowledge

The multiplicities and the accumulator are known only by the prover, and are
evaluated as part of the protocol, so zero-knowledge must be added to the
corresponding polynomials. To do this in kimchi, we use the same technique as
with the other prover polynomials: we randomize the last evaluations (or rows,
on the domain) of the polynomials.

The constraint on each step of the accumulator is not enforced on these rows,
nor on the row before them, which holds the final value of the accumulator. No
queries can be made on any of these rows, and table entries on them cannot be
used.

## Recap

So to recap, the prover:

1. commits to the witness
2. samples the joint combiner $j$, and combines the columns of the table with it
3. counts how many times each entry of the table is looked up, and commits to
   the multiplicities $m$
4. samples $\beta$
5. computes the accumulator, and commits to it
6. evaluates both polynomials as part of the protocol.
