---
layout: single
title:  "Half Adder"
categories: [Digital Logic Design]
date: 2026-11-18
classes: wide
tags:
  - Digital Logic Design
  - dld
  - Hardware
---


So far, every circuit we built was a single gate. In this post we join two gates together and get something that actually does math that is a circuit that **adds two bits**. It is called a **half adder**, and it is the first step toward understanding how a computer adds numbers.

### How we add in decimal
Before going to binary, look at how we add in decimal. Take 7 + 5:
```
   7
 + 5
 ----
  12
```

The answer does not fit in one digit. So we write **2** in this column and **carry 1** to the next column on the left. The carry happens because a single decimal digit can only go up to 9.

## Revisiting adding in binary

Binary has only two digits, 0 and 1. So the carry comes much sooner, as soon as the answer reaches 2. When we add two single bits, there are only four possible cases:
```
   0       0       1       1
 + 0     + 1     + 0     + 1
 ----    ----    ----    ----
  00      01      01      10
```

The first three are easy. The last one is the interesting one. 1 + 1 = 2, and 2 in binary is **10**. Just like 7 + 5 in decimal, the answer does not fit in one digit, so we write **0** and **carry 1**.

So every answer has two parts:

- **Sum (S):** the right digit. This is the one we write down in this column.
- **Carry (C):** the left digit. This is the one that goes to the next column.

That is why every answer above is written with two digits (00, 01, 01, 10). The left digit is the carry and the right digit is the sum.

## What is a half adder?
A half adder is a circuit with **two inputs** and **two outputs**:

- Inputs: **A** and **B**, the two bits we want to add.
- Outputs: **S** (Sum) and **C** (Carry).

It is a **combinational circuit**. This means the outputs depend only on the inputs at this moment. It has no memory. One thing to note is that in decimal addition when we add numbers with many digits, every column except the first one has to add **three** things which are the two digits, plus the carry coming from the column on its right. A half adder has only two inputs, so it has no way to take in a carry. It can only handle the first (rightmost) column. A circuit that also takes the incoming carry is called a **full adder** which we will discuss in the future.

## Truth table

| A   | B   | Carry (C) | Sum (S) | In decimal |
| --- | --- | --------- | ------- | ---------- |
| 0   | 0   | 0         | 0       | 0          |
| 0   | 1   | 0         | 1       | 1          |
| 1   | 0   | 0         | 1       | 1          |
| 1   | 1   | 1         | 0       | 2          |

The Carry column is placed before the Sum column so you can read C and S together as a two bit binary number. The last column shows that number in decimal, and it is always A + B.

## Finding the expressions

We have two outputs, so we need two expressions. Look at each output column on its own.

**Sum column:** 0, 1, 1, 0. The Sum is 1 when the inputs are **different** and 0 when they are the **same**. We have seen this exact column before. It is the XOR gate.

If we write it as a sum of products from the truth table, S is 1 in row 2 (A = 0, B = 1) and in row 3 (A = 1, B = 0):

```
S = A'B + AB' = A ⊕ B
```

**Carry column:** 0, 0, 0, 1. The Carry is 1 **only when both inputs are 1**. That is the AND gate.

```
C = A · B
```

So a half adder is just **one XOR gate and one AND gate**, both fed with the same two inputs.

## Checking with K-maps

We can confirm both expressions with 2-variable K-maps.

**K-map for Sum:**

||B = 0|B = 1|
|---|---|---|
|**A = 0**|0|1|
|**A = 1**|1|0|

The two 1s sit on a diagonal. They are not next to each other, so we cannot group them. Each 1 stays as its own term, and we get S = A'B + AB'. This diagonal (checkerboard) pattern is the sign of an XOR.

**K-map for Carry:**

||B = 0|B = 1|
|---|---|---|
|**A = 0**|0|0|
|**A = 1**|0|1|

There is only one 1, in the cell where A = 1 and B = 1. A single cell gives the term AB, so C = AB.

## Logic diagram

![[HA9.png]]

A dot (●) means the wire splits into two. A plain crossing (┼) means the two wires pass over each other without connecting. Input A goes to the top input of both gates, and input B goes to the bottom input of both gates. The same two signals feed both gates, and each gate looks at them in its own way.

## Half Adder Lab (with a 7486 and a 7408)

We will be needing:

- Breadboard
- 7486 IC (XOR)
- 7408 IC (AND)
- 5 V power supply
- 2 LEDs (two different colors make it easier, one for Sum and one for Carry)
- 2 resistors (220 Ω works well, anything up to 1 kΩ is fine)
- Jumper wires

Place your XOR and AND ICs on the breadboard as follows:
![[HA1.jpg]]

Connect pin 14 and pin 7 of both the ICs to HIGH and GND supply:
![[HA2.jpg]]

Connect one wire to **pin 1 of the 7486**. This is **input A**. Connect a second wire to **pin 2 of the 7486**. This is **input B**. Put the free ends of both wires on ground for now, so A = 0 and B = 0. To make an input 1, we move its wire to HIGH.
![[HA3.jpg]]

Send the same inputs to the AND chip...
![[HA4.jpg]]

Now get your resistors and LEDs for both your Sum and Carry ICs...
![[HA8.jpg]]
And now lets start with...
### Testing all four cases

Lets now test the truth table! We go in the same order as the truth table, starting from 0 + 0.

| A    | B    | Carry LED | Sum LED |
| ---- | ---- | --------- | ------- |
| LOW  | LOW  | OFF       | OFF     |
| LOW  | HIGH | OFF       | ON      |
| HIGH | LOW  | OFF       | ON      |
| HIGH | HIGH | ON        | OFF     |

**Case 1: 0 + 0**

Both wires are on ground. The XOR gate sees two inputs that are the same, so Sum = 0. The AND gate needs both inputs to be 1, so Carry = 0. Both LEDs are OFF. The LEDs read **00**, and 0 + 0 = 0.

![[HA8 1.jpg]]

**Case 2: 0 + 1**

Move **wire B** to HIGH. Now the inputs are different, so the XOR gate gives Sum = 1 and the Sum LED turns ON. The AND gate still has one input at 0, so Carry stays 0 and the Carry LED stays OFF. The LEDs read **01**, and 0 + 1 = 1.
![[HA7.jpg]]

**Case 3: 1 + 0**

Move **wire B** back to ground, then move **wire A** to HIGH. The inputs are still different, so we get the same result as case 2: Sum LED ON, Carry LED OFF, reading **01**. This makes sense, because 1 + 0 and 0 + 1 are the same thing. The order of the inputs does not matter in addition, and it does not matter for XOR and AND either.
![[HA6.jpg]]

**Case 4: 1 + 1**

Now move **wire B** to HIGH as well, so both wires are on HIGH. The XOR gate sees two inputs that are the same, so Sum = 0 and the **Sum LED turns OFF**. The AND gate sees both inputs at 1, so Carry = 1 and the **Carry LED turns ON**. The LEDs read **10**, which is 2 in binary.

![[HA5.jpg]]

This shows that the half adder adds two bits correctly in all four cases. The XOR gate gives us the digit we write down, and the AND gate tells us when we need to carry.

In the next post we will build the **half subtractor**, which uses almost the same circuit to subtract one bit from another!
