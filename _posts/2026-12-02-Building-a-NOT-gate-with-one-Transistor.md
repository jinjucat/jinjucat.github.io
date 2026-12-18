---
layout: single
title:  "Building a NOT Gate with Transistors"
categories: [Digital Logic Design]
date: 2026-12-02
classes: wide
tags:
  - Digital Logic Design
  - dld
  - Hardware
---

This is the second post in the Digital Logic Design blog series where we are playing with transistors. The first post explained how a single transistor switches an LED on and off. This post builds on that circuit and turns it into a NOT gate.

If you haven't read the first post, I highly recommend that you read it because this one assumes you understand what electrons are, how a resistor limits current, how an LED lights up, and how the transistor's internal switch works.

## Revising what a NOT gate does
We know that a NOT gate simply flips the signal. If the input is HIGH, the output is LOW. If the input is LOW, the output is HIGH. It is the simplest logic gate as it has one input, one output, and the output is always the opposite.

## How is this different from the first circuit?
In the first circuit, the LED was in series with the transistor. The LED was part of the chain between +5 V and GND. When the transistor was on, the chain was complete and the LED lit. When the transistor was off, the chain was broken and the LED was dark. That circuit did the same thing as the input, HIGH in, LED on. LOW in, LED off. It was a switch, not a logic gate. A NOT gate needs to do the opposite, HIGH in, LED off. LOW in, LED on. To achieve that, we need a new idea which is the pull-up resistor.

## What is a pull-up resistor?
### The problem
The transistor can do one thing to pin 2:
* When it is ON, it connects pin 2 to GND (through pin 1). Pin 2 goes LOW.
* When it is OFF, it lets go of pin 2. Pin 2 is not connected to anything.

"Not connected to anything" is not the same as HIGH. It is floating, an undefined voltage that could be anything. We need something to pull pin 2 up to +5 V when the transistor lets go.

### The solution
Connect a resistor from +5 V to pin 2. That is the pull-up resistor. It does two jobs:

1. **When the transistor is off:** the pull-up resistor is the only thing connected to pin 2. It pulls pin 2 up toward +5 V. The output is HIGH.
2. **When the transistor is on:** pin 2 is connected to GND through the transistor. Current flows from +5 V through the pull-up resistor and through the transistor to GND. The transistor is a much stronger pull than the resistor, so pin 2 stays near 0 V. The output is LOW.

### Why it must be a resistor and not a plain wire
If you used a plain wire from +5 V to pin 2, then when the transistor turned on, +5 V would be connected directly to GND through the wire and the transistor. That is a short circuit. Huge current would flow, and something would burn. The resistor makes the pull weak. When the transistor turns on, only about 5 mA flows through the pull-up to GND. That is safe.

## The parts we need
Everything from the first circuit, plus one more resistor:

* **1× DTC143ZSA transistor**
* **2× 1 kΩ resistor** 
* **1× LED**
* **Breadboard, jumper wires, 5 V supply**

## Wiring the circuit on the breadboard

Hold the transistor with the flat face toward you. 
1. **Place the transistor.** Each leg in its own row.

![[NT1.jpg]]

2. **Pin 1 (left leg) to GND.** Run a jumper from pin 1's row to the GND rail.
![[NT2.jpg]]

3. Input wire on pin 3 (right leg). Touch the other end to +5 V for HIGH or to GND for LOW.
![[NT3.jpg]]
4. 1 kΩ pull-up resistor. One leg in pin 2's row (middle leg). Other leg in the +5 V rail. This connects pin 2 to +5 V.
![[NT4.jpg]]
5. 330 Ω resistor. One leg in pin 2's row (middle leg). Other leg in an empty row.
![[NT5.jpg]]
6. LED. Long leg in the same row as the 330 Ω's free leg. Short leg in the GND rail. The LED lights when the input is LOW and turns off when the input is HIGH. In the image below the LED lights up as input is at GND.
![[NT6.jpg]]

Here we see the LED is not lighting up as the input wire is at HIGH.
![[NT7.jpg]]

### The chain from +5 V to GND through the LED

```
+5 V → 1 kΩ → pin 2 → 330 Ω → LED long leg → LED short leg → GND
```

### The chain from +5 V to GND through the transistor (when on)

```
+5 V → 1 kΩ → pin 2 → inside transistor → pin 1 → GND
```

Pin 2 sits at the junction of these two chains. Its voltage decides whether the LED is on or off.


## Two paths from pin 2

This is the key idea of the NOT gate. Pin 2 has two routes to GND:

**Route 1: the LED branch.** Pin 2 → 330 Ω → LED → GND. This route needs about 2 V across the LED to work.

**Route 2: the transistor.** Pin 2 → inside the transistor → pin 1 → GND. This route needs only about 0.2 V when the transistor is on.

When the transistor is on, route 2 is wide open and pulls pin 2 down to about 0.2 V. Route 1 needs 2 V but only gets 0.2 V, so it is blocked. The LED is off.

When the transistor is off, route 2 is closed. The only way for electrons to leave pin 2 is route 1, through the LED. The pull-up raises pin 2, the LED gets enough voltage, and it lights up.

## Input LOW: the LED turns on

### What happens step by step

1. Pin 3 is at GND (0 V). The emitter (pin 1) is also at GND.
2. There is no voltage difference between pin 3 and pin 1. No current flows into the base through the 4.7 kΩ internal resistor.
3. The 47 kΩ internal resistor holds the base at 0 V, the same as the emitter.
4. The emitter–base wall is at full height. Electrons in the emitter cannot cross it.
5. The transistor is off. No electrons flow from pin 1 to pin 2. Route 2 is closed.

### Where the electrons go

6. The pull-up resistor connects pin 2 to +5 V. With route 2 closed, the only path is route 1: through the LED.
7. Electrons leave GND and enter the LED's short leg (cathode, N side).
8. The voltage at pin 2 is high enough (about 2.7 V) to push electrons over the LED's internal wall.
9. Electrons cross the LED's PN junction, fall into holes, and release light. The LED glows.
10. Electrons exit the LED's long leg, pass through the 330 Ω resistor, arrive at pin 2, continue through the 1 kΩ pull-up, and reach +5 V.

### The full electron path

```
GND → LED short leg → LED (light!) → LED long leg → 330 Ω → pin 2 → 1 kΩ → +5 V
```

### The voltages

The 5 V from the supply is split across three parts:

|Part|Voltage drop|
|---|---|
|1 kΩ pull-up|about 2.3 V|
|330 Ω resistor|about 0.6 V|
|LED|about 2.1 V|
|**Total**|**5.0 V**|

Pin 2 is between the 1 kΩ and the 330 Ω. Its voltage is 5 V minus the 2.3 V drop across the 1 kΩ, which is about 2.7 V. That counts as HIGH.About 2.3 mA flows through the LED.

## Input HIGH: the LED turns off

### The control current

1. Pin 3 is at +5 V. The 4.7 kΩ internal resistor connects pin 3 to the base.
2. The emitter (pin 1) is at 0 V. The voltage from pin 3 to pin 1 is 5 V. After the 4.7 kΩ drops most of it, the base sits at about 0.7 V above the emitter.
3. That 0.7 V push shrinks the emitter–base wall.
4. About 0.9 mA flows from pin 3 through the 4.7 kΩ into the base, through the base–emitter junction, and out pin 1 to GND. This is the control current.

### The wall opens

5. The emitter–base wall is now low. Electrons from GND flood into the emitter (pin 1).
6. They spill over the lowered wall into the thin base.
7. Most cross the base without being captured and reach the collector (pin 2).
8. They exit pin 2.

### Where do the electrons at pin 2 go?

9. The electrons leaving pin 2 have two routes to choose from.

**Route 1 (the LED branch):** pin 2 → 330 Ω → LED → GND. This needs about 2 V across the LED.

**Route 2 (the transistor):** pin 2 is already connected to GND through the transistor. Wait — the electrons just came OUT of pin 2 from the transistor. What is going on?

Here is the clearer picture: the transistor holds pin 2 at about 0.2 V. The pull-up resistor pushes electrons from +5 V down through the 1 kΩ to pin 2. Those electrons arrive at pin 2 and immediately pass through the transistor (emitter → collector path, in reverse for electrons) to GND. This is route 2.

Route 1 (the LED branch) connects pin 2 to GND. But pin 2 is at 0.2 V, and the LED needs 2 V. The LED's wall is too tall. No electrons go through it.

### Why pin 2 stays at 0.2 V

The transistor is on hard. Its current gain is at least 80, so with 0.9 mA into the base, it could carry up to 72 mA. The pull-up only feeds about 5 mA. The transistor can easily handle that, so it holds pin 2 at about 0.2 V no matter how much the pull-up tries to raise it.

Think of a bathtub. The pull-up is a tap filling it. The transistor is a wide-open drain. The tap cannot fill the bathtub faster than the drain empties it. The water level stays at the bottom.

### The full electron path

```
GND → pin 1 (emitter) → base → collector → pin 2 → 1 kΩ → +5 V
```

The LED is bypassed. It gets only 0.2 V. It stays off.



## Why the LED branch uses a separate resistor

You might wonder: the 1 kΩ pull-up is already a resistor. Why add the 330 Ω?

Without the 330 Ω, when the transistor is off, the LED would be in a chain with only the 1 kΩ pull-up. The current would be:

```
(5 V − 2 V) / 1,000 Ω = 3 mA
```

That is dim but would work. The 330 Ω is optional for brightness and without it, the LED is dimmer. But it is good practice because:

1. It gives you separate control over the LED current without changing the pull-up value.
2. If you replace the LED with another circuit that takes more current, the pull-up still limits the current correctly.
3. The pull-up value is chosen for the transistor, not the LED. Mixing both jobs in one resistor leads to compromises.

## The NOT gate at electron level — complete trace

### Input LOW (output HIGH, LED on)

1. Pin 3 is at 0 V. No base current. The 47 kΩ internal resistor holds the base at 0 V.
2. The emitter–base wall is at full height. No electrons cross from emitter to collector.
3. The transistor is off. Route 2 (through the transistor) is closed.
4. The pull-up connects pin 2 to +5 V through 1 kΩ. Pin 2 rises.
5. Electrons from GND enter the LED's short leg.
6. Pin 2 is at about 2.7 V. The LED sees about 2.1 V across it. Its internal wall opens.
7. Electrons cross the LED's PN junction: they climb over the wall from the N side to the P side.
8. Each electron falls into a hole on the P side and releases a photon. Light comes out.
9. Electrons exit the LED's long leg, pass through the 330 Ω (losing energy as heat), arrive at pin 2.
10. From pin 2, they continue through the 1 kΩ pull-up (losing more energy as heat) and reach +5 V.
11. The power supply recycles them back to GND, and the loop continues.

### Input HIGH (output LOW, LED off)

1. Pin 3 is at +5 V. About 0.9 mA flows through the 4.7 kΩ into the base.
2. The base rises to 0.7 V above the emitter. The emitter–base wall shrinks.
3. Electrons from GND flood into the emitter (pin 1).
4. They cross the lowered wall into the base. The base is thin — most pass through.
5. A few electrons (about 1 in 7 at this current level) fall into holes in the base. The control current from pin 3 replaces them.
6. The rest cross the base into the collector and exit pin 2.
7. At pin 2, the electrons join those coming from +5 V through the 1 kΩ pull-up.
8. Wait.... that doesn't make sense. Let me be more precise.

Actually, here is what happens at pin 2:

* The 1 kΩ pull-up feeds electrons from +5 V toward pin 2.
* The transistor connects pin 2 to GND.
* The electrons from +5 V flow through the 1 kΩ, arrive at pin 2, and immediately pass through the transistor (collector → base → emitter) to GND via pin 1.
* Pin 2 is held at about 0.2 V.
* The LED branch connects pin 2 (0.2 V) to GND (0 V). That is only 0.2 V across the whole branch. The LED needs 2 V. No electrons go through the LED.
* The LED is dark.

## Conclusion

This push-and-pull between a pull-up resistor and a transistor is the foundation of every logic gate built from discrete transistors. The NOR gate and the NAND gate, which are covered in the next posts, use the same idea with two transistors instead of one.
