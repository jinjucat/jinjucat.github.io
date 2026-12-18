---
layout: single
title:  "Building an OR Gate with Transistors"
categories: [Digital Logic Design]
date: 2026-12-05
classes: wide
tags:
  - Digital Logic Design
  - dld
  - Hardware
---

This is the fifth post in the Digital Logic Design blog series where we are dealing with transistors. The previous posts covered the transistor switch, the NOT gate, the NOR gate, and the NAND gate. In this post, we combine a NOR gate and a NOT gate to build an OR gate. If we haven't covered the NOR gate and NOT gate circuits yet, it helps to go back and review them first, as this build assumes we understand how both work.

## Revising what an OR gate does...
An OR gate has two inputs (A and B) and one output. The output is HIGH when either input is HIGH, or when both are HIGH. The output is LOW only when both inputs are LOW.

| Input A | Input B | Output |
| :--- | :--- | :--- |
| LOW | LOW | LOW |
| LOW | HIGH | HIGH |
| HIGH | LOW | HIGH |
| HIGH | HIGH | HIGH |

## Why NOR + NOT

The same logic from the AND gate applies here. A single NPN transistor always inverts, and two transistors in parallel (NOR) also invert. We cannot get a non-inverting function without flipping the result a second time. Earlier, our AND gate used NAND + NOT (series + inverter). Now, our OR gate uses NOR + NOT (parallel + inverter). Both require three transistors.

## The idea: NOR + NOT = OR
The OR gate consists of two stages connected by a wire:

**Stage 1: NOR gate (Q1 and Q2)**
* Q1 and Q2 in parallel (both pin 1 to GND, both pin 2 to the same output point).
* A $1\text{ k}\Omega$ pull-up on the shared pin 2.
* Inputs A and B go to Q1 pin 3 and Q2 pin 3.
* The NOR output is at the shared pin 2 point.

**Stage 2: NOT gate (Q3)**
* Q3 with its own $1\text{ k}\Omega$ pull-up on Q3's pin 2.
* Q3's pin 3 is connected to the NOR output.
* The OR output is at Q3's pin 2.
* The $330\text{ }\Omega$ + LED goes on Q3's pin 2 to show the final output.

A wire from the shared Q1/Q2 pin 2 to Q3's pin 3 connects the two stages.

## The parts we need

* **3× DTC143ZSA transistors**
* **2× $1\text{ k}\Omega$ resistors**
* **1× $330\text{ }\Omega$ resistor**
* **1× LED**
* **Breadboard, jumper wires, $5\text{ V}$ supply**

## Wiring the circuit on the breadboard
We hold each transistor with the flat face toward us: left = pin 1, middle = pin 2, right = pin 3.

#### Stage 1: the NOR gate (Q1 and Q2)
1. Place Q1 on the breadboard, with each leg in its own row.
2. Place Q2 a few rows away, with each leg in its own row.
3. Place Q3 a few rows away from Q2, with each leg in its own row.
![[OR_T2.jpg]]
4. Q1 pin 1 (left leg) to GND. Wire from Q1's left leg row to the GND rail.
5. Q2 pin 1 (left leg) to GND. Wire from Q2's left leg row to the GND rail.
6. Q3 pin 1 (left leg) to GND. Wire from Q3's left leg row to the GND rail.
![[OR_T3.jpg]]
7. Q1 pin 3 (right leg) is input A. Touch it to +5 V for HIGH or to GND for LOW.
8. Q2 pin 3 (right leg) is input B. Touch it to +5 V for HIGH or to GND for LOW.
![[OR_T4.jpg]]
9. First 1 kΩ pull-up. One leg in Q2's middle leg row (pin 2). Other leg in the +5 V rail.
![[OR_T5.jpg]]
Join Q1 pin 2 and Q2 pin 2. Wire from Q1's middle leg row to Q2's middle leg row. This is the shared NOR output point.
![[OR_T6.jpg]]

#### Stage 2: the NOT gate (Q3)

11. Wire from Q2's middle leg row (the shared NOR output) to Q3's right leg row (pin 3). This feeds the NOR result into Q3.
![[OR_T7.jpg]]

12. Second 1 kΩ pull-up. One leg in Q3's middle leg row (pin 2). Other leg in the +5 V rail. This is the OR output.
![[OR_T8.jpg]]
13. 330 Ω resistor. One leg in Q3's middle leg row (pin 2). Other leg in an empty row.
![[OR_T9.jpg]]
14. LED. Long leg in the same row as the 330 Ω's free leg. Short leg in the GND rail.
![[OR_T10.jpg]]

## How it works: the two stages

The NOR gate does the heavy lifting, and Q3 simply flips the result.

### The wire

The wire carries the NOR output voltage to Q3's input (pin 3):

* **NOR output HIGH ($\approx 2.7\text{ V}$):** Both inputs were LOW, so neither transistor pulled the NOR output down. Q3 sees HIGH, turns on, and pulls the OR output LOW. LED off.
* **NOR output LOW ($\approx 0.2\text{ V}$):** At least one input was HIGH, so at least one transistor pulled the NOR output down. Q3 sees LOW, stays off, and the pull-up raises the OR output HIGH. LED on.

Q3 flips whatever the NOR gives it: NOR HIGH becomes OR LOW, and NOR LOW becomes OR HIGH.

## All four cases at electron level

### Case 1: A LOW, B LOW (OR output LOW, LED off)

**Stage 1 (NOR):**

1. Q1's pin 3 is at GND. There is no base current, so Q1's emitter-base wall stays at full height and Q1 remains off.
2. Q2's pin 3 is at GND. The same situation applies, so Q2 remains off.
3. Neither transistor connects the NOR output to GND.
4. The first pull-up raises the NOR output to about $2.7\text{ V}$. The NOR output is HIGH.

**The wire:**

5. $2.7\text{ V}$ reaches Q3's pin 3. Since that is above $1.3\text{ V}$, Q3 reads it as HIGH.

**Stage 2 (NOT):**

6. About $0.4\text{ mA}$ flows through Q3's $4.7\text{ k}\Omega$ internal resistor into Q3's base. The input is $2.7\text{ V}$ rather than the full $5\text{ V}$, so the current is lower than the usual $0.9\text{ mA}$, though still enough to turn Q3 on.
7. Q3's emitter (pin 1) is at GND. The base rises to $0.7\text{ V}$ above the emitter, and Q3's wall drops.
8. Electrons from GND flood into Q3's emitter, cross the base, and exit Q3's collector (pin 2).
9. Q3 is on, pulling the OR output down to about $0.2\text{ V}$.
10. The LED branch sees $0.2\text{ V}$, which is well below the $2\text{ V}$ it needs to light. LED off.

**Electron path through stage 2:**

```
GND → Q3 pin 1 → Q3 emitter → Q3 base → Q3 collector → Q3 pin 2 → second 1 kΩ → +5 V
```

**Result:** OR output is LOW and the LED is off. Neither input is HIGH, so the OR of nothing is nothing.
![[OR_T14 1.jpg]]
### Case 2: A HIGH, B LOW (OR output HIGH, LED on)

**Stage 1 (NOR):**

1. Q1's pin 3 is at $+5\text{ V}$. About $0.9\text{ mA}$ flows through Q1's $4.7\text{ k}\Omega$ internal resistor into Q1's base.
2. Q1's emitter (pin 1) is at GND. The base rises to $0.7\text{ V}$ above the emitter, and Q1's wall drops.
3. Electrons from GND flood into Q1's emitter, cross the base, and exit Q1's collector (pin 2) into the NOR output point.
4. Q1 is on, pulling the NOR output down to about $0.2\text{ V}$.
5. Q2's pin 3 is at GND, so Q2 is off. However, Q1 alone is enough to pull the NOR output LOW.

**The wire:**

6. $0.2\text{ V}$ reaches Q3's pin 3. Since that is below $0.5\text{ V}$, Q3 reads it as LOW.

**Stage 2 (NOT):**

7. No base current flows into Q3. The $47\text{ k}\Omega$ internal resistor holds Q3's base at the same voltage as Q3's emitter ($0\text{ V}$).
8. Q3's wall stays at full height, keeping Q3 off.
9. The second pull-up raises the OR output, leaving the LED branch as the only path for electrons.
10. Electrons flow: `GND → LED short leg → LED (light!) → LED long leg → 330 Ω → Q3 pin 2 → second 1 kΩ → +5 V`.
11. The OR output sits at about $2.7\text{ V}$, and the LED is on.

**Electron paths through both stages:**

```
Stage 1: GND → Q1 pin 1 → Q1 emitter → Q1 base → Q1 collector → Q1 pin 2 → first 1 kΩ → +5 V

Stage 2: GND → LED short leg → LED (light!) → LED long leg → 330 Ω → Q3 pin 2 → second 1 kΩ → +5 V
```

**Result:** OR output is HIGH and the LED is on. Input A is HIGH, meeting the OR condition.
![[OR_T13.jpg]]
### Case 3: A LOW, B HIGH (OR output HIGH, LED on)

**Stage 1 (NOR):**

1. Q1's pin 3 is at GND, so Q1 is off.
2. Q2's pin 3 is at $+5\text{ V}$. About $0.9\text{ mA}$ flows into Q2's base.
3. Q2's wall drops, and electrons flood from Q2's emitter to Q2's collector.
4. Q2 is on, pulling the NOR output down to about $0.2\text{ V}$.

**The wire:**

5. $0.2\text{ V}$ reaches Q3's pin 3 (LOW).

**Stage 2 (NOT):**

6. Q3 is off, the pull-up raises the OR output, and the LED lights.

This is the mirror image of Case 2: Q2 does the work in Stage 1 while Q1 sits idle.

**Result:** OR output is HIGH and the LED is on. Input B is HIGH, meeting the OR condition.
![[OR_T11.jpg]]
### Case 4: A HIGH, B HIGH (OR output HIGH, LED on)

**Stage 1 (NOR):**

1. Q1's pin 3 is at $+5\text{ V}$, dropping Q1's wall and turning Q1 on.
2. Q2's pin 3 is at $+5\text{ V}$, dropping Q2's wall and turning Q2 on.
3. Both transistors pull the NOR output toward GND. The pull-up current of about $5\text{ mA}$ splits between them, with each carrying about $2.5\text{ mA}$.
4. The NOR output sits at about $0.2\text{ V}$. Having two transistors pulling does not drop the voltage lower than in Cases 2 and 3.

**The wire:**

5. $0.2\text{ V}$ reaches Q3's pin 3 (LOW).

**Stage 2 (NOT):**

6. Q3 is off, the pull-up raises the OR output, and the LED lights.

**Result:** OR output is HIGH and the LED is on. Both inputs are HIGH, meeting the OR condition.

![[OR_T14 2.jpg]]
## AND gate vs OR gate side by side

| Feature | AND gate | OR gate |
| :--- | :--- | :--- |
| Stage 1 | NAND (series) | NOR (parallel) |
| Stage 2 | NOT (Q3) | NOT (Q3) |
| Transistors | 3 | 3 |
| Q1 pin 1 goes to | Q2 pin 2 (series link) | GND |
| Q2 pin 1 goes to | GND | GND |
| LED on when | Both inputs HIGH | Any input HIGH |
| LED off when | Any input LOW | Both inputs LOW |

The only physical difference is where Q1's pin 1 connects. In the AND gate, it goes to Q2's pin 2 (series). In the OR gate, it goes to GND (parallel). Everything else (Q3, both pull-ups, the $330\text{ }\Omega$ resistor, and the LED) is identical.

## Why parallel in stage 1 gives OR
In the NOR gate (Stage 1), Q1 and Q2 are in parallel, meaning either one can pull the NOR output LOW on its own. As a result, the NOR output is LOW whenever A or B is HIGH.

Q3 flips that behavior:

* NOR LOW $\rightarrow$ OR HIGH.
* NOR HIGH $\rightarrow$ OR LOW.

Thus, the OR output is HIGH whenever A or B is HIGH, which is the OR function.

If the transistors were in series instead (NAND), both would need to be on to pull the output LOW. Flipping that with Q3 produces an AND gate, where the output is HIGH only when both inputs are HIGH.

* **Parallel $\rightarrow$ either one $\rightarrow$ NOR $\rightarrow$ flip $\rightarrow$ OR.**
* **Series $\rightarrow$ both $\rightarrow$ NAND $\rightarrow$ flip $\rightarrow$ AND.**

## Conclusion
NOR flips the result once, and NOT flips it again. Two flips bring us back to the original OR logic:

* **Any input HIGH $\rightarrow$ NOR output LOW $\rightarrow$ Q3 off $\rightarrow$ OR output HIGH $\rightarrow$ LED on.**
* **Both inputs LOW $\rightarrow$ NOR output HIGH $\rightarrow$ Q3 on $\rightarrow$ OR output LOW $\rightarrow$ LED off.**
