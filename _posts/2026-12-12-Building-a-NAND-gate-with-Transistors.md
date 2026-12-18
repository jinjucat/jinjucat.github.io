---
layout: single
title:  "Building a NAND Gate with Transistors"
categories: [Digital Logic Design]
date: 2026-12-12
classes: wide
tags:
  - Digital Logic Design
  - dld
  - Hardware
---

In this post, we rearrange the two transistors from parallel to series and turn the circuit into a NAND gate!

## Revising what a NAND gate does
A NAND gate has two inputs (A and B) and one output. The output is LOW only when both inputs are HIGH. In every other case, the output is HIGH.

| Input A | Input B | Output |
| :------ | :------ | :----- |
| LOW     | LOW     | HIGH   |
| LOW     | HIGH    | HIGH   |
| HIGH    | LOW     | HIGH   |
| HIGH    | HIGH    | LOW    |

### How is this different from the NOR gate?
In the NOR gate, the two transistors were side by side (parallel), each with its own independent route from the output to GND so either could pull the output LOW on its own. In the NAND gate, the two transistors are stacked one above the other (series). There is only one route from the output to GND, and it passes through both transistors, meaning both must be on for electrons to reach GND.

### The key wiring change

In the NOR gate:
* Q1 pin 1 goes to GND.
* Q2 pin 1 goes to GND.
* Both transistors touch GND directly.

In the NAND gate:
* Q1 pin 1 goes to Q2 pin 2 (not to GND).
* Q2 pin 1 goes to GND.
* Only Q2 touches GND; Q1 reaches GND only through Q2.

That single wire (connecting Q1 pin 1 to Q2 pin 2 instead of GND) is the entire difference between a NOR gate and a NAND gate.

## The parts we need

Same as the NOR gate:

* **2× DTC143ZSA transistors**
* **1× $1\text{ k}\Omega$ resistor**
* **1× $330\text{ }\Omega$ resistor**
* **1× LED**
* **Breadboard, jumper wires, $5\text{ V}$ supply**

## Wiring the circuit on the breadboard

We hold each transistor with the flat face toward us: left = pin 1, middle = pin 2, right = pin 3.

1. **Place Q1** on the breadboard, with each leg in its own row.
2. **Place Q2** a few rows away, with each leg in its own row.
![[NAND_T1 1.jpg]]
3. **Q2 pin 1 (left leg) to GND.** Run a wire from Q2's left leg row to the GND rail. Only Q2 connects directly to GND.
![[NAND_T2.jpg]]
4. **Q1 pin 1 to Q2 pin 2.** Run a wire from Q1's left leg row to Q2's middle leg row. This stacks Q1 on top of Q2.
![[NAND_T3.jpg]]
5. **$1\text{ k}\Omega$ pull-up.** Place one leg in the $+5\text{ V}$ rail and the other leg in Q1's middle leg row (pin 2). This is the output point.
![[NAND_T4.jpg]]
6. **$330\text{ }\Omega$ resistor.** Place one leg in Q1's middle leg row (pin 2) and the other leg in an empty row.
![[NAND_T5.jpg]]
7. **LED.** Place the long leg in the same row as the $330\text{ }\Omega$ resistor's free leg, and the short leg in the GND rail.
![[NAND_T6.jpg]]
8. **Q1 pin 3 (right leg)** serves as input A.
9. **Q2 pin 3 (right leg)** serves as input B.
![[NAND_T7.jpg]]

### What connects where

The output point is Q1's pin 2 (middle leg), which has three connections:

* The $1\text{ k}\Omega$ pull-up going up to $+5\text{ V}$.
* The $330\text{ }\Omega$ + LED branch going down to GND.
* Q1's collector, which leads through Q1's switch to Q1's emitter (pin 1).

Q1's emitter does not go to GND; it goes to Q2's collector (pin 2) through the wire, and Q2's emitter (pin 1) goes to GND.

The chain from the output to GND is:

```
Output → Q1 pin 2 → Q1's switch → Q1 pin 1 → wire → Q2 pin 2 → Q2's switch → Q2 pin 1 → GND
```

Both switches must be closed for this chain to be complete.



## Two routes from the output point

Unlike the NOR gate, which had three routes, the NAND gate has only two:

* **Route 1 (the LED branch):** `Output → 330 Ω → LED → GND`. Needs about $2\text{ V}$ across the LED.
* **Route 2 (through both transistors):** `Output → Q1 → wire → Q2 → GND`. Needs both switches closed, with a total drop of about $0.4\text{ V}$ ($0.2\text{ V}$ per transistor).

If Route 2 is complete, the output is pulled LOW and the LED is off. If Route 2 is broken at any point, the output goes HIGH and the LED is on.

## Case 1: A LOW, B LOW (output HIGH, LED on)

### What happens inside Q1

1. Q1's pin 3 is at GND, so no current flows through the $4.7\text{ k}\Omega$ internal resistor into Q1's base.
2. The $47\text{ k}\Omega$ internal resistor holds Q1's base at the same voltage as Q1's emitter.
3. Q1's emitter-base wall stays at full height, preventing electrons from crossing from emitter to collector.
4. Q1 is off, breaking Route 2 at Q1.

### What happens inside Q2

5. Q2's pin 3 is at GND, creating the same condition.
6. Q2 is off, breaking Route 2 at Q2 as well.

### Where the electrons go

7. Route 2 is broken in two places, leaving no path from the output to GND through the transistors.
8. The only path is Route 1 through the LED branch.
9. Electrons leave GND, enter the LED's short leg, cross the LED's PN junction (releasing light), exit the long leg, pass through the $330\text{ }\Omega$ resistor, arrive at the output point, continue through the $1\text{ k}\Omega$ pull-up, and reach $+5\text{ V}$.

![[NAND_T9.jpg]]

### The full electron path

```
GND → LED short leg → LED (light!) → LED long leg → 330 Ω → output point → 1 kΩ → +5 V
```

The output is about $2.7\text{ V}$ (HIGH), and the LED is on.


## Case 2: A HIGH, B LOW (output HIGH, LED on)

This case is what sets the NAND gate apart from the NOR gate. In the NOR gate, one HIGH input was enough to pull the output LOW; in the NAND gate, it is not.

### What happens inside Q2

1. Q2's pin 3 is at GND, so there is no base current.
2. Q2's wall stays at full height, keeping Q2 completely off.
3. Q2's pin 2 is disconnected from GND and left floating.

### What happens inside Q1

4. Q1's pin 3 is at $+5\text{ V}$, and current tries to flow through the $4.7\text{ k}\Omega$ resistor into Q1's base.
5. For Q1 to turn on, its base must be about $0.7\text{ V}$ above its emitter (pin 1).
6. Q1's pin 1 is connected by the wire to Q2's pin 2.
7. Because Q2 is off, Q2's pin 2 is floating and has no path to GND.

### Why Q1 cannot turn on

8. Base current tries to flow from `pin 3 → 4.7 kΩ → base → emitter → pin 1 → wire → Q2 pin 2`, but Q2's pin 2 is a dead end.
9. A tiny amount of charge shifts briefly: some electrons move from Q1's emitter through the $47\text{ k}\Omega$ internal resistor to Q1's base, raising Q1's emitter voltage.
10. Within a fraction of a second, Q1's emitter rises until it is only $0.7\text{ V}$ below the base, eliminating the voltage push across the base-emitter junction.
11. Everything stops and no continuous current flows. Instead of a steady current, it is just a brief slosh of charge into a dead end, much like tilting a sealed bottle.
12. Without continuous base current, the emitter-base wall does not stay open, so no electrons stream from emitter to collector.
13. Q1 cannot conduct. Route 2 is broken at Q2, leaving Q1 stuck even though its pin 3 is HIGH.

### Where the electrons go

14. Route 2 is broken, so the transistor chain cannot connect the output to GND.
15. Route 1 (the LED branch) is the only path; the pull-up raises the output, and the LED lights.
![[NAND_T8.jpg]]
### The full electron path

```
GND → LED short leg → LED (light!) → LED long leg → 330 Ω → output point → 1 kΩ → +5 V
```

The output is about $2.7\text{ V}$ (HIGH), and the LED is on.

### Why this doesn't happen in the NOR gate

In the NOR gate, Q1's pin 1 connects directly to GND, giving the base current a complete loop (`+5 V → 4.7 kΩ → base → emitter → GND`). That continuous current holds the wall open so Q1 conducts.

In the NAND gate, Q1's pin 1 goes to Q2's pin 2, which leads nowhere when Q2 is off. Without a complete loop, there is no continuous current and no conduction.


## Case 3: A LOW, B HIGH (output HIGH, LED on)

### What happens inside Q1

1. Q1's pin 3 is at GND, so there is no base current and Q1's wall stays at full height.
2. Q1 is off, blocking any electrons from passing from the output through Q1.

### What happens inside Q2

3. Q2's pin 3 is at $+5\text{ V}$, sending about $0.9\text{ mA}$ into Q2's base.
4. Q2's emitter (pin 1) is at GND, giving the base current a complete loop (`+5 V → 4.7 kΩ → base → emitter → GND`).
5. Q2's wall drops, and electrons from GND flood into Q2's emitter, cross the base, and reach Q2's collector (pin 2).
6. Q2 is on and ready to carry electrons from its pin 2 to GND.

### But Q2 has nothing to carry

7. Q2's pin 2 connects by wire to Q1's pin 1.
8. Because Q1 is off and its wall is at full height, no electrons pass from Q1's pin 2 (the output) through Q1 to Q1's pin 1.
9. No electrons arrive at Q2's pin 2 from above. Q2 is on and waiting, but the corridor is blocked at Q1.
10. It works like an open door at the end of a hallway blocked by a locked door: being open does not help if nothing can reach it.

### Where the electrons go

11. Route 2 is broken at Q1. Even with Q2 on, the chain remains incomplete.
12. Route 1 is the only path, so the LED lights.

![[NAND_T10.jpg]]
### The full electron path

```
GND → LED short leg → LED (light!) → LED long leg → 330 Ω → output point → 1 kΩ → +5 V
```

The output is about $2.7\text{ V}$ (HIGH), and the LED is on.

## Case 4: A HIGH, B HIGH (output LOW, LED off)

This is the only case where the output goes LOW.

### What happens inside Q2

1. Q2's pin 3 is at $+5\text{ V}$, sending about $0.9\text{ mA}$ into Q2's base.
2. Q2's emitter (pin 1) is at GND, completing the base current loop.
3. Q2's emitter-base wall drops, and electrons from GND flood into Q2's emitter.
4. They cross the thin base, with most passing through to the collector.
5. They exit Q2's pin 2. Q2's pin 2 sits at a low voltage of about $0.2\text{ V}$ above GND because Q2's switch is closed and its emitter is at GND.
6. Q2 is fully on.

### What happens inside Q1

7. Q1's pin 3 is at $+5\text{ V}$, and current tries to flow through the $4.7\text{ k}\Omega$ resistor into Q1's base.
8. Q1's pin 1 connects by wire to Q2's pin 2.
9. Because Q2 is on, Q2's pin 2 is at about $0.2\text{ V}$, placing Q1's emitter at about $0.2\text{ V}$.
10. Q1's emitter now has a path to GND through Q2, unlike in Case 2 where Q2 was off and created a dead end.
11. Base current flows in a complete loop: `+5 V → 4.7 kΩ → Q1 base → Q1 emitter → pin 1 → wire → Q2 pin 2 → through Q2 → Q2 pin 1 → GND`.
12. Q1's base rises to about $0.7\text{ V}$ above its emitter (putting the base at about $0.9\text{ V}$).
13. Q1's emitter-base wall drops.
14. Electrons from Q2's pin 2 flow through the wire into Q1's emitter (pin 1), cross Q1's lowered wall, pass through Q1's thin base, and exit Q1's collector (pin 2) into the output point.
15. Q1 is fully on.

### The complete chain

With both switches closed, the full chain from the output to GND is complete:

```
Output (Q1 pin 2) → Q1 collector → Q1 base → Q1 emitter → Q1 pin 1
  → wire → Q2 pin 2 → Q2 collector → Q2 base → Q2 emitter → Q2 pin 1 → GND
```

### Where the electrons go

16. Electrons from GND enter Q2's pin 1 (emitter), cross Q2's lowered wall, pass through Q2's base, and exit Q2's pin 2 (collector).
17. The wire carries them from Q2's pin 2 to Q1's pin 1 (emitter).
18. They cross Q1's lowered wall, pass through Q1's base, and exit Q1's pin 2 (collector) into the output point.
19. From the output point, they travel up through the $1\text{ k}\Omega$ pull-up to $+5\text{ V}$.

![[NAND_T11.jpg]]
### The full electron path

```
GND → Q2 pin 1 → Q2 emitter → Q2 base → Q2 collector → Q2 pin 2
    → wire → Q1 pin 1 → Q1 emitter → Q1 base → Q1 collector → Q1 pin 2
    → output point → 1 kΩ → +5 V
```

### Why series means "both must be on"

In a parallel arrangement (NOR), there are two separate corridors from the output to GND, so opening either one is enough. In a series arrangement (NAND), there is one corridor with two doors: Q1's switch and Q2's switch. Electrons can only travel from the output to GND if both doors are open. If Q1 is on while Q2 is off, electrons pass through Q1 into the wire only to hit a dead end at Q2. If Q2 is on while Q1 is off, Q2 is ready to conduct to GND, but Q1 blocks electrons from reaching it. Only when both are on does the full corridor open.


## The wire between Q1 pin 1 and Q2 pin 2

This wire is the defining feature of the NAND gate, separating its behavior from the NOR gate.

### What it does

It makes Q1 depend on Q2. Even when Q1's pin 3 is HIGH, Q1 cannot conduct unless Q2 provides a path to GND for Q1's emitter.

If Q1's pin 1 went to GND instead of Q2's pin 2, both transistors would have independent paths to GND and either could pull the output LOW alone, creating a NOR gate.

### The dependency chain

* Q2 can turn on by itself because its emitter (pin 1) goes directly to GND, always providing a complete path.
* Q1 can only turn on if Q2 is already on, because Q1's emitter reaches GND only through Q2.
* Both must be on for the output to go LOW.

## NOR vs NAND side by side

| Feature | NOR gate | NAND gate |
| :--- | :--- | :--- |
| Transistor arrangement | Parallel (side by side) | Series (stacked) |
| Q1 pin 1 goes to | GND | Q2 pin 2 |
| Q2 pin 1 goes to | GND | GND |
| Routes to GND | Two (one per transistor) | One (through both) |
| Output LOW when | Either input HIGH | Both inputs HIGH |
| Output HIGH when | Both inputs LOW | Any input LOW |

## Conclusion

In a NAND gate, we have two switches in series. Both must close to connect the output to GND; if either switch is open, the chain is broken and the output stays HIGH.

* **Both inputs HIGH $\rightarrow$ both on $\rightarrow$ chain complete $\rightarrow$ output pulled to GND $\rightarrow$ LOW $\rightarrow$ LED off.**
* **Any input LOW $\rightarrow$ that transistor off $\rightarrow$ chain broken $\rightarrow$ pull-up wins $\rightarrow$ output HIGH $\rightarrow$ LED on.**
