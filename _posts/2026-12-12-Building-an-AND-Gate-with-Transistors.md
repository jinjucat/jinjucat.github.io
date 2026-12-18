---
layout: single
title:  "Building an AND Gate with Transistors"
categories: [Digital Logic Design]
date: 2026-12-12
classes: wide
tags:
  - Digital Logic Design
  - dld
  - Hardware
---

This is the fifth post in the Digital Logic Design blog series. The previous posts covered the transistor switch, the NOT gate, the NOR gate, and the NAND gate. In this post, we combine a NAND gate and a NOT gate to build an AND gate. If you haven't covered the NAND gate and NOT gate circuits yet, it helps to go back and review them first, as this build assumes we understand how both work.

## What an AND gate does
An AND gate has two inputs (A and B) and one output. The output is HIGH only when both inputs are HIGH. In every other case, the output is LOW.

| Input A | Input B | Output |
| :------ | :------ | :----- |
| LOW     | LOW     | LOW    |
| LOW     | HIGH    | LOW    |
| HIGH    | LOW     | LOW    |
| HIGH    | HIGH    | HIGH   |

## Why we can't build AND with one or two transistors
A single NPN transistor always inverts: when the input is HIGH, it pulls the output LOW, and when the input is LOW, the output goes HIGH. There is no way to arrange one transistor so that a HIGH input gives a HIGH output through a pull-up resistor. One or two transistors give us NOT (one transistor), NOR (two in parallel), or NAND (two in series). All of these invert, and none of them give AND. To get AND, we need to invert twice: once to get the NAND function, and once more to flip it back. That requires three transistors.


## The idea: NAND + NOT = AND

The AND gate consists of two stages connected by a wire:

**Stage 1: NAND gate (Q1 and Q2)**

* Q1 and Q2 in series, with a $1\text{ k}\Omega$ pull-up on Q1's pin 2.
* Inputs A and B go to Q1 and Q2.
* The NAND output is at Q1's pin 2.

**Stage 2: NOT gate (Q3)**

* Q3 with its own $1\text{ k}\Omega$ pull-up on Q3's pin 2.
* Q3's pin 3 is connected to the NAND output.
* The AND output is at Q3's pin 2.
* The $330\text{ }\Omega$ + LED goes on Q3's pin 2 to show the final output.

A wire from Q1's pin 2 to Q3's pin 3 connects the two stages, feeding the NAND output directly into the NOT input.


## The parts we need

* **3× DTC143ZSA transistors** (Q1, Q2, Q3)
* **2× $1\text{ k}\Omega$ resistors**
* **1× $330\text{ }\Omega$ resistor**
* **1× LED**
* **Breadboard, jumper wires, $5\text{ V}$ supply**


## Wiring the circuit on the breadboard

We hold each transistor with the flat face toward us: left = pin 1, middle = pin 2, right = pin 3.

#### Stage 1: the NAND gate (Q1 and Q2)

1. Place Q1 on the breadboard, with each leg in its own row.
2. Place Q2 a few rows away, with each leg in its own row.
3. Place Q3 a few rows away from Q2, with each leg in its own row.
![[AND_T1.jpg]]
4. Q2 pin 1 (left leg) to GND. Wire from Q2's left leg row to the GND rail. Only Q2 goes to GND.
5. Q3 pin 1 (left leg) to GND. Wire from Q3's left leg row to the GND rail.
![[AND_T2.jpg]]
6. Q1 pin 1 to Q2 pin 2. Wire from Q1's left leg row to Q2's middle leg row. This stacks Q1 on top of Q2.
![[AND_T3.jpg]]
7. Q1 pin 3 (right leg) is input A. Touch it to +5 V for HIGH or to GND for LOW.
8. Q2 pin 3 (right leg) is input B. Touch it to +5 V for HIGH or to GND for LOW.
![[AND_T4 1.jpg]]
9. First 1 kΩ pull-up. One leg in Q1's middle leg row (pin 2). Other leg in the +5 V rail. This is the NAND output.
![[AND_T5.jpg]]
#### Stage 2: the NOT gate (Q3)

10. First 1 kΩ pull-up. One leg in Q3's middle leg row (pin 2). Other leg in the +5 V rail. This is the AND output.
![[AND_T6 1.jpg]]
11. 330 Ω resistor. One leg in Q3's middle leg row (pin 2). Other leg in an empty row.
![[AND_T7.jpg]]
12. LED. Long leg in the same row as the 330 Ω's free leg. Short leg in the GND rail.
![[AND_T8.jpg]]
13. Wire from Q1's middle leg row (the NAND output) to Q3's right leg row (pin 3). This feeds the NAND result into Q3.
![[AND_T9.jpg]]

## How it works: the two stages

The AND gate introduces no new physics; it simply connects a NAND gate and a NOT gate with one wire. The key is tracking what voltage the wire carries and how Q3 responds to it.

### The wire

The wire carries the NAND output voltage to Q3's input (pin 3):

* **NAND output HIGH ($\approx 2.7\text{ V}$):** Well above the $1.3\text{ V}$ threshold that Q3 needs to turn on. Q3 turns on and pulls the AND output LOW. LED off.
* **NAND output LOW ($\approx 0.4\text{ V}$):** Well below the $0.5\text{ V}$ threshold. Q3 stays off, and the pull-up raises the AND output HIGH. LED on.

Q3 flips whatever the NAND gives it: NAND HIGH becomes AND LOW, and NAND LOW becomes AND HIGH.

## All four cases at electron level

### Case 1: A LOW, B LOW (AND output LOW, LED off)

**Stage 1 (NAND):**

1. Both Q1 and Q2 have pin 3 at GND. Neither receives base current, so both walls stay at full height.
2. Both transistors are off, breaking the chain (`output → Q1 → Q2 → GND`) in two places.
3. The first pull-up raises the NAND output to about $2.7\text{ V}$.
4. Electrons flow through the NAND's pull-up path only (there is no LED on the NAND stage).

**The wire:**

5. The wire carries $2.7\text{ V}$ from Q1's pin 2 to Q3's pin 3 (HIGH).

**Stage 2 (NOT):**

6. Q3's pin 3 is at $2.7\text{ V}$, which is above $1.3\text{ V}$.
7. About $0.4\text{ mA}$ flows through Q3's $4.7\text{ k}\Omega$ internal resistor into Q3's base. The current is lower than the full $0.9\text{ mA}$ because the input is $2.7\text{ V}$ instead of $5\text{ V}$, but it is still enough.
8. Q3's emitter (pin 1) is at GND. The base rises to $0.7\text{ V}$ above the emitter, and Q3's wall drops.
9. Electrons from GND flood into Q3's emitter, cross the base, and exit Q3's collector (pin 2).
10. Q3 is on, pulling the AND output down to about $0.2\text{ V}$.
11. The LED branch sees $0.2\text{ V}$, which is well below the $2\text{ V}$ it needs. LED off.

**Electron path through stage 2:**

```
GND → Q3 pin 1 → Q3 emitter → Q3 base → Q3 collector → Q3 pin 2 → second 1 kΩ → +5 V
```

**Result:** AND output is LOW and the LED is off.

![[AND_T12.jpg]]
### Case 2: A HIGH, B LOW (AND output LOW, LED off)

**Stage 1 (NAND):**

1. Q1's pin 3 is at $+5\text{ V}$, while Q2 is off (pin 3 at GND).
2. Q1 cannot conduct because its emitter (pin 1) connects to Q2's pin 2, and Q2 is off. It hits a dead end, and the brief slosh of charge stops almost instantly.
3. The chain is broken at Q2, so no electrons flow from the output through the transistors.
4. The first pull-up raises the NAND output to about $2.7\text{ V}$ (HIGH).

**The wire:**

5. $2.7\text{ V}$ reaches Q3's pin 3 (HIGH).

**Stage 2 (NOT):**

6. Q3 turns on, just as in Case 1.
7. The AND output is pulled down to about $0.2\text{ V}$. LED off.

**Result:** AND output is LOW and the LED is off.

![[AND_T9 1.jpg]]
(Apologies for cropping the input wires out!)
### Case 3: A LOW, B HIGH (AND output LOW, LED off)

**Stage 1 (NAND):**

1. Q1 is off (pin 3 at GND). Q2 is on (pin 3 at $+5\text{ V}$), but Q1 blocks electrons from reaching Q2.
2. The chain is broken at Q1.
3. The first pull-up raises the NAND output to about $2.7\text{ V}$ (HIGH).

**The wire:**

4. $2.7\text{ V}$ reaches Q3's pin 3 (HIGH).

**Stage 2 (NOT):**

5. Q3 turns on, pulling the AND output down to about $0.2\text{ V}$. LED off.

**Result:** AND output is LOW and the LED is off.
![[AND_T11.jpg]]
### Case 4: A HIGH, B HIGH (AND output HIGH, LED on)

This is the only case where the LED lights.

**Stage 1 (NAND):**

1. Q2's pin 3 is at $+5\text{ V}$ and Q2's emitter is at GND. Base current flows, the wall drops, and Q2 turns on, bringing Q2's pin 2 down to about $0.2\text{ V}$.
2. Q1's pin 3 is at $+5\text{ V}$. Q1's emitter (pin 1) connects to Q2's pin 2 (at about $0.2\text{ V}$). Because Q2 is on, Q1's emitter now has a path to GND through Q2.
3. Q1's base current flows in a complete loop: `+5 V → 4.7 kΩ → Q1 base → Q1 emitter → wire → Q2 → GND`.
4. Q1's wall drops, and electrons flow from Q2's pin 2 through Q1 to the NAND output.
5. The chain is complete: `NAND output → Q1 → wire → Q2 → GND`.
6. The NAND output is pulled down. Q1 drops about $0.2\text{ V}$ and Q2 drops about $0.2\text{ V}$, leaving the NAND output at about $0.4\text{ V}$.

**The wire:**

7. The wire carries $0.4\text{ V}$ from Q1's pin 2 to Q3's pin 3. Since that is below $0.5\text{ V}$, Q3 reads it as LOW.

**Stage 2 (NOT):**

8. Q3's pin 3 is at $0.4\text{ V}$, which is below the $0.5\text{ V}$ threshold.
9. No base current flows into Q3. The $47\text{ k}\Omega$ internal resistor holds Q3's base at the same voltage as the emitter.
10. Q3's wall stays at full height, keeping Q3 off.
11. The second pull-up raises the AND output, leaving the LED branch as the only path.
12. Electrons flow: `GND → LED short leg → LED (light!) → LED long leg → 330 Ω → Q3 pin 2 → second 1 kΩ → +5 V`.
13. The AND output sits at about $2.7\text{ V}$, and the LED is on.

**Electron paths through both stages:**

```
Stage 1: GND → Q2 pin 1 → Q2 → Q2 pin 2 → wire → Q1 pin 1 → Q1 → Q1 pin 2 → first 1 kΩ → +5 V

Stage 2: GND → LED short leg → LED (light!) → LED long leg → 330 Ω → Q3 pin 2 → second 1 kΩ → +5 V
```

The two stages have separate electron paths: Stage 1 drains current through the NAND transistors, while Stage 2 sends current through the LED. They share only the voltage on the wire.

**Result:** AND output is HIGH and the LED is on.

![[AND_T10.jpg]]
## Why the NAND's $0.4\text{ V}$ is low enough to keep Q3 off

The DTC143ZSA needs about $1.3\text{ V}$ on pin 3 to turn on, and stays off below about $0.5\text{ V}$. The NAND output in Case 4 is about $0.4\text{ V}$, which sits safely below $0.5\text{ V}$ so Q3 stays off. If we stacked three transistors in series (a three-input NAND), the LOW output would rise to about $0.6\text{ V}$. That is above $0.5\text{ V}$ and dangerously close to the turn-on threshold, meaning the NOT stage might not read it as a clean LOW. This is one reason deep series stacking has practical limits.


## Why two separate pull-up resistors

Each stage needs its own pull-up because each stage has its own output point:

* The first pull-up (on Q1's pin 2) pulls the NAND output HIGH when the NAND chain is broken.
* The second pull-up (on Q3's pin 2) pulls the AND output HIGH when Q3 is off.

If we removed the first pull-up, the NAND output would float when both transistors are off. A floating voltage is unpredictable because it could drift anywhere between $0\text{ V}$ and $5\text{ V}$, sending a random voltage to Q3's pin 3 and causing erratic behavior.

If we removed the second pull-up, the AND output would float when Q3 is off, causing the LED to glow dimly or flicker. Each pull-up gives its stage a clean, well-defined HIGH.


## Why no LED on the NAND stage

The LED and $330\text{ }\Omega$ resistor are only on Stage 2 (the AND output). Stage 1 (the NAND output) has no LED for three reasons:

1. We care about the final AND result, not the intermediate NAND result.
2. Adding an LED to the NAND output would draw current and lower its HIGH voltage. The NAND HIGH sits at about $2.7\text{ V}$, and an LED would drop it further, potentially weakening the signal going to Q3.
3. For debugging, we can temporarily connect an LED to the NAND output to check its state, then remove it once verified.

## Conclusion

NAND flips the result once, and NOT flips it again. Two flips bring us back to the original AND logic:

* **Both inputs HIGH $\rightarrow$ NAND output LOW $\rightarrow$ Q3 off $\rightarrow$ AND output HIGH $\rightarrow$ LED on.**
* **Any input LOW $\rightarrow$ NAND output HIGH $\rightarrow$ Q3 on $\rightarrow$ AND output LOW $\rightarrow$ LED off.**
