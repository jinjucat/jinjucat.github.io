---
layout: single
title:  "Building a NOR Gate with Transistors"
categories: [Digital Logic Design]
date: 2026-12-03
classes: wide
tags:
  - Digital Logic Design
  - dld
  - Hardware
---

In this post, we add a second transistor to the NOT gate and turn it into a NOR gate. If you haven't covered the NOT gate circuit yet, it helps to go back and review it first, as this build assumes we understand the pull-up resistor, the two routes from pin 2, and why the transistor wins when it is on.

## Revising what a NOR gate does...
A NOR gate has two inputs (A and B) and one output. The output is HIGH only when both inputs are LOW. If either input is HIGH, or both are HIGH, the output is LOW.

| Input A | Input B | Output |
| :------ | :------ | :----- |
| LOW     | LOW     | HIGH   |
| LOW     | HIGH    | LOW    |
| HIGH    | LOW     | LOW    |
| HIGH    | HIGH    | LOW    |

### How is this different from the NOT gate?
The NOT gate had one transistor, while the NOR gate has two transistors side by side sharing the same output point. Each transistor can pull the output LOW on its own: if either one turns on, the output goes LOW, and the output stays HIGH only when both transistors are off.

"Side by side" corresponds to the electrical term "parallel," meaning both transistors connect independently between the same output point and GND.


## The parts we need...
* **2× DTC143ZSA transistors**
* **1× $1\text{ k}\Omega$ resistor**
* **1× $330\text{ }\Omega$ resistor**
* **1× LED**
* **Breadboard, jumper wires, $5\text{ V}$ supply**

## Wiring the circuit on the breadboard
We hold each transistor with the flat face toward us: left = pin 1, middle = pin 2, right = pin 3.

1. **Place Q1** on the breadboard, with each leg in its own row.
2. **Place Q2** a few rows away, with each leg in its own row.
![[NOR_T1.jpg]]
3. **Q1 pin 1 (left leg) to GND.** Run a wire from Q1's left leg row to the GND rail.
4. **Q2 pin 1 (left leg) to GND.** Run a wire from Q2's left leg row to the GND rail.
![[NOR_T2.jpg]]
5. **Join Q1 pin 2 and Q2 pin 2.** Run a wire from Q1's middle leg row to Q2's middle leg row. This shared row is the output point.
![[NOR_T3.jpg]]
6. **$1\text{ k}\Omega$ pull-up.** Place one leg in the $+5\text{ V}$ rail and the other leg in Q1's middle leg row (the shared output point).
![[NOR_T4.jpg]]
7. **$330\text{ }\Omega$ resistor.** Place one leg in Q1's middle leg row (the shared output point) and the other leg in an empty row.
![[NOR_T5.jpg]]
8. **Q1 pin 3 (right leg)** serves as input A.
9. **Q2 pin 3 (right leg)** serves as input B.

![[NOR_T6.jpg]]

9. **LED.** Place the long leg in the same row as the $330\text{ }\Omega$ resistor's free leg, and the short leg in the GND rail.
![[NOR_T7.jpg]]

### What connects where

The output point is the shared strip where both pin 2 legs meet, with four connections attached:

* The $1\text{ k}\Omega$ pull-up going up to $+5\text{ V}$.
* The $330\text{ }\Omega$ + LED branch going down to GND.
* Q1's collector (pin 2), which leads through Q1's switch to GND.
* Q2's collector (pin 2), which leads through Q2's switch to GND.

## Three routes from the output point

This uses the same two-route concept from the NOT gate, expanded to three routes from the output point to GND:

* **Route 1 (the LED branch):** `Output → 330 Ω → LED → GND`. Needs about $2\text{ V}$ across the LED.
* **Route 2 (through Q1):** `Output → Q1 pin 2 → Q1's switch → Q1 pin 1 → GND`. Needs only about $0.2\text{ V}$ when Q1 is on.
* **Route 3 (through Q2):** `Output → Q2 pin 2 → Q2's switch → Q2 pin 1 → GND`. Needs only about $0.2\text{ V}$ when Q2 is on.

If Route 2 or Route 3 (or both) is open, the output is pulled down to about $0.2\text{ V}$, leaving the LED branch without enough voltage. If both Route 2 and Route 3 are closed, only Route 1 remains, and the LED lights.

## Case 1: A LOW, B LOW (output HIGH, LED on)

### What happens inside Q1

1. Q1's pin 3 is at GND ($0\text{ V}$), so no current flows through the $4.7\text{ k}\Omega$ internal resistor into Q1's base.
2. The $47\text{ k}\Omega$ internal resistor holds Q1's base at $0\text{ V}$, matching Q1's emitter.
3. Q1's emitter-base wall stays at full height, keeping the electrons in Q1's emitter blocked behind the wall.
4. No electrons cross from Q1's emitter to Q1's collector.
5. Q1 is completely off, keeping Route 2 closed.


### What happens inside Q2

6. Q2's pin 3 is at GND ($0\text{ V}$), creating the same condition as Q1.
7. With no base current and the wall at full height, no electrons cross.
8. Q2 is completely off, keeping Route 3 closed.

### Where the electrons go

9. Both Route 2 and Route 3 are closed, so neither transistor pulls the output down.
10. The only path is Route 1 through the LED branch.
11. Electrons leave GND and enter the LED's short leg (cathode, N side).
12. The pull-up raises the output point to about $2.7\text{ V}$, placing about $2.1\text{ V}$ across the LED. That is enough to push electrons over the LED's internal PN junction wall.
13. Electrons cross the junction, fall into holes on the P side, and release photons as light.
14. Electrons exit the LED's long leg, pass through the $330\text{ }\Omega$ resistor, arrive at the output point, continue through the $1\text{ k}\Omega$ pull-up, and reach $+5\text{ V}$.
![[NOR_T7 1.jpg]]
### The full electron path

```
GND → LED short leg → LED (light!) → LED long leg → 330 Ω → output point → 1 kΩ → +5 V
```

About $2.3\text{ mA}$ flows, the LED is on, and the output is HIGH (about $2.7\text{ V}$).

## Case 2: A HIGH, B LOW (output LOW, LED off)

### What happens inside Q1

1. Q1's pin 3 is at $+5\text{ V}$, so current flows from $+5\text{ V}$ through the $4.7\text{ k}\Omega$ internal resistor into Q1's base.
2. Q1's emitter (pin 1) is at $0\text{ V}$ (GND), allowing the base to rise to about $0.7\text{ V}$ above the emitter.
3. That $0.7\text{ V}$ push shrinks Q1's emitter-base wall.
4. About $0.9\text{ mA}$ of control current flows (`+5 V → 4.7 kΩ → base → emitter → GND`), forming the small stream that opens the wall.
5. Electrons from GND flood into Q1's emitter (pin 1) and cross the lowered wall into the thin base.
6. Most electrons (about 6 out of 7 at this current level) pass through the base without being captured and reach Q1's collector (pin 2).
7. They exit Q1's pin 2 into the output point.
8. Q1 is on, opening Route 2 wide.

### What happens inside Q2

9. Q2's pin 3 is at GND, so there is no base current.
10. Q2's wall stays at full height, preventing electrons from crossing.
11. Q2 is completely off, keeping Route 3 closed.

### Where the electrons go

12. Q1 is on and holds the output point at about $0.2\text{ V}$ (the collector-to-emitter drop when the transistor is fully on).
13. The pull-up feeds electrons from $+5\text{ V}$ through the $1\text{ k}\Omega$ resistor; they arrive at the output point and immediately pass through Q1 to GND at about $5\text{ mA}$.
14. The LED branch connects the output point ($0.2\text{ V}$) to GND ($0\text{ V}$), leaving only $0.2\text{ V}$ across the LED branch. Since the LED needs about $2\text{ V}$ to open its internal wall, $0.2\text{ V}$ is nowhere near enough.
15. No electrons pass through the LED, keeping it off.
![[NOR_T10 1.jpg]]
### The full electron path

```
GND → Q1 pin 1 (emitter) → Q1 base → Q1 collector → Q1 pin 2 → output point → 1 kΩ → +5 V
```

The LED is bypassed completely, and the output is LOW (about $0.2\text{ V}$).

### Why Q1 alone is enough

Q1 can carry far more current than the $5\text{ mA}$ provided by the pull-up. Because the pull-up is weak and the transistor is strong, one transistor pulling the output down is enough to win. Even with Q2 off, Q1 handles the entire load by itself.


## Case 3: A LOW, B HIGH (output LOW, LED off)

### What happens inside Q1

1. Q1's pin 3 is at GND, so there is no base current and the wall stays at full height.
2. Q1 is off, keeping Route 2 closed.

### What happens inside Q2

3. Q2's pin 3 is at $+5\text{ V}$, sending about $0.9\text{ mA}$ into Q2's base through the $4.7\text{ k}\Omega$ internal resistor.
4. Q2's emitter-base wall shrinks, and electrons from GND flood into Q2's emitter.
5. They cross the lowered wall, pass through the thin base, and reach Q2's collector (pin 2).
6. They exit Q2's pin 2 into the output point.
7. Q2 is on, opening Route 3 wide.

### Where the electrons go

8. Q2 holds the output point at about $0.2\text{ V}$, just as Q1 did in Case 2.
9. Electrons from the $1\text{ k}\Omega$ pull-up flow through Q2 to GND.
10. The LED branch receives only $0.2\text{ V}$, so the LED stays off.
![[NOR_T8.jpg]]
### The full electron path

```
GND → Q2 pin 1 (emitter) → Q2 base → Q2 collector → Q2 pin 2 → output point → 1 kΩ → +5 V
```

This is the mirror image of Case 2: Q2 does the work while Q1 sits idle.


## Case 4: A HIGH, B HIGH (output LOW, LED off)

### What happens inside Q1

1. Q1's pin 3 is at $+5\text{ V}$, sending about $0.9\text{ mA}$ into Q1's base.
2. Q1's wall shrinks, and electrons flood from emitter to collector.
3. Q1 is on, opening Route 2.

### What happens inside Q2

4. Q2's pin 3 is at $+5\text{ V}$, sending about $0.9\text{ mA}$ into Q2's base.
5. Q2's wall shrinks, and electrons flood from emitter to collector.
6. Q2 is on, opening Route 3.

### Where the electrons go

7. Both transistors pull the output toward GND.
8. The output sits at about $0.2\text{ V}$, the same as in Cases 2 and 3; having two transistors pulling does not drop the voltage lower since $0.2\text{ V}$ is already close to $0\text{ V}$.
9. The pull-up current of about $5\text{ mA}$ splits evenly between the two transistors, with each carrying about $2.5\text{ mA}$.
10. The LED branch still gets only $0.2\text{ V}$, so the LED stays off.

![[NOR_T9 1.jpg]]
### The full electron paths (both active)

```
Path through Q1: GND → Q1 pin 1 → Q1 emitter → Q1 base → Q1 collector → Q1 pin 2 → output point → 1 kΩ → +5 V

Path through Q2: GND → Q2 pin 1 → Q2 emitter → Q2 base → Q2 collector → Q2 pin 2 → output point → 1 kΩ → +5 V
```

Both paths carry electrons, producing the same outcome as a single active transistor: the output is LOW and the LED is off.

## Why parallel means "either one wins"

In the NOT gate, there was one transistor and one route to GND, so the output went LOW only when that single transistor was on.

In the NOR gate, there are two transistors and two separate routes to GND, each working independently. If Q1 opens its route, the output is pulled LOW regardless of Q2's state, and the same holds if Q2 opens its route. The output stays HIGH only when both routes are closed.

It works like a room with two doors to the outside: if either door opens, the wind blows in, and the room stays calm only when both doors are shut.


## Voltage summary for all four cases

| Case | A | B | Q1 | Q2 | Output voltage | Current through LED | LED |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | LOW | LOW | off | off | $\approx 2.7\text{ V}$ (HIGH) | $\approx 2.3\text{ mA}$ | on |
| 2 | HIGH | LOW | on | off | $\approx 0.2\text{ V}$ (LOW) | $\approx 0\text{ mA}$ | off |
| 3 | LOW | HIGH | off | on | $\approx 0.2\text{ V}$ (LOW) | $\approx 0\text{ mA}$ | off |
| 4 | HIGH | HIGH | on | on | $\approx 0.2\text{ V}$ (LOW) | $\approx 0\text{ mA}$ | off |

## Conclusion

A NOR gate consists of two switches in parallel, meaning either switch can pull the output LOW on its own. The output is HIGH only when both switches are open (both inputs LOW).

* **Both inputs LOW $\rightarrow$ both off $\rightarrow$ pull-up wins $\rightarrow$ output HIGH $\rightarrow$ LED on.**
* **Any input HIGH $\rightarrow$ that transistor on $\rightarrow$ pulls output to GND $\rightarrow$ output LOW $\rightarrow$ LED off.**
