---
layout: single
title:  "Switching an LED with a Transistor"
categories: [Digital Logic Design]
date: 2026-12-12
classes: wide
tags:
  - Digital Logic Design
  - dld
  - Hardware
---

This blog explains every single thing that happens when we use a transistor to turn an LED on and off. By the end we will understand what electrons are doing inside each part, why each part is where it is, and why nothing else would work!

## What we are building...
A circuit where an LED turns on when we give the input a HIGH signal (+5 V), and turns off when we give it a LOW signal (0 V or GND) and one transistor controls the LED. 

### What we need...
- **1× DTC143ZSA transistor** 
- **1× 330 Ω resistor** 
- **1× LED** 
- **1× breadboard** 
- **Jumper wires** 
- **A 5 V power supply** 
### So what really is electricity?
We  know that everything is made of atoms. Each atom has a core (the nucleus) and tiny particles called electrons spinning around it. Electrons carry a negative charge. In metals like copper wire, some electrons are not locked to any one atom. They drift freely through the metal. These are called free electrons. A copper wire is full of them even when nothing is connected.

When we connect a power supply, it pushes electrons in one direction. That movement of electrons is called current. More electrons moving per second means more current. Current is measured in amperes (A). The circuits here use milliamperes (mA), which are thousandths of an ampere. 1 mA is roughly 6 million billion electrons passing a point every second.

Voltage is the push. A 5 V supply pushes harder than a 3 V supply. Think of it exactly as water pressure, higher pressure pushes more water through a pipe. The +5 V terminal pulls electrons in. The GND terminal pushes electrons out. Electrons flow from GND through the circuit and back to +5 V.

>Quick Note! Engineers draw current flowing from +5 V to GND. That is called conventional current. Electrons actually move the other way, from GND toward +5 V. Both descriptions are correct. They describe the same flow from opposite ends. This blog uses the electron direction because it makes the physics clearer.

We are already familiar with resistors and know that a resistor is a part that slows electrons down. It is made of a material that lets electrons through, but makes them bump and collide along the way. Each collision turns a tiny bit of the electron's energy into heat.

## The Insides of an LED

LED stands for Light Emitting Diode. It is a one way valve for electrons that gives off light when electrons pass through it. By now we know that it has two legs one of them is the:
- **Long leg = anode = positive side.** This is where conventional current enters, or where electrons leave and the other one is the...
- **Short leg = cathode = negative side.** This is where conventional current exits, or where electrons enter.

The LED only works in one direction. If you flip it, no current flows and no light comes out. Now lets get into the details... So the LED is made of two types of semiconductor material joined together:
1- **N-type silicon** has been mixed with atoms that donate extra free electrons. It has more electrons than it needs.
2- **P-type silicon** has been mixed with atoms that grab electrons, leaving empty spots called holes. A hole is simply a place where an electron could sit but isn't.

Where the N side meets the P side, something happens at the boundary:
1. Some free electrons from the N side drift across and fall into holes on the P side.
2. This creates a thin zone at the boundary with no free electrons and no holes. It is called the depletion zone.
3. The depletion zone has an electric field that pushes electrons back toward the N side. It acts like a wall.
4. The wall is about 2 V tall for a typical LED (varies by colour).

### How the LED lights up
When we connect the LED correctly in a circuit:

1. The power supply pushes electrons into the short leg (the N side).
2. The electrons pile up at the wall.
3. If the voltage across the LED is high enough (about 2 V), the electrons have enough energy to climb over the wall.
4. They cross into the P side and fall into holes.
5. When an electron falls into a hole, it drops to a lower energy level. The energy difference is released as a photon which is a particle of light (honestly how beautiful it all is when it makes sense).
6. The electrons continue out through the long leg and back toward the power supply.

### Why direction actually matters...
If we connect the LED backwards (long leg toward GND, short leg toward +5 V), the wall gets wider instead of narrower. No electrons can cross, no light is produced, and no current flows. The LED is not damaged by being backwards it just simply does nothing. You might be thinking that why the long leg must face toward +5 V? Well that's because electrons enter the short leg from the GND side of the circuit. They travel through the LED and exit the long leg toward the +5 V side. If the long leg faces GND, the electrons would be trying to enter the wrong side, and the wall blocks them.

## Inside the transistor
### So what is a transistor?
A transistor is a switch that us control with a tiny bit of electricity instead of your finger. A small current on one leg controls a much larger current through the other two legs and it has three legs.

### The DTC143ZSA
This is a digital transistor. "Digital" means it has two resistors built into the package, so we can connect it directly to logic signals without adding external resistors. Inside the package:
- A **4.7 kΩ resistor** between pin 3 and the base. This limits the control current.
- A **47 kΩ resistor** between the base and the emitter. This pulls the base down to the emitter's voltage when nothing is connected to pin 3, so the transistor stays off by default.
- The **transistor itself**, which is an NPN type.

### The pins...
Hold the transistor with the flat face toward you and the legs pointing down:

| Position | Pin   | Connects to inside               | Job                                                    |
| -------- | ----- | -------------------------------- | ------------------------------------------------------ |
| Left     | Pin 1 | Emitter (directly)               | Where the big current enters from GND                  |
| Middle   | Pin 2 | Collector (directly)             | Where the big current exits toward the LED             |
| Right    | Pin 3 | Base (through a 4.7 kΩ resistor) | Where the tiny control current enters to open the wall |

Pin 3 does not carry the big current. It only sends about 0.9 mA to tell the transistor to turn on. The big current of about 9 mA flows between pin 1 and pin 2.

#### The NPN sandwich
Inside the chip, three layers of silicon sit side by side, touching each other:

```
Emitter (N)  |  Base (P)  |  Collector (N)
```

The base is always the middle layer. Electrons must cross it to get from the emitter to the collector.

**The legs outside do not match this order.** The middle leg (pin 2) connects to the collector, not the base. The right leg (pin 3) connects to the base, not the collector. Thin wires inside the package connect each leg to its layer. The manufacturer chose the leg order for manufacturing reasons, not to match the layer order. When the transistor is on, electrons travel inside the chip starting from emitter → base → collector. They do not travel out one leg and into another. The chip is tiny and the layers are touching.

### The two walls..
Wherever N-type silicon meets P-type silicon, a wall forms (called a depletion zone). The transistor has two of these:

1. **Emitter–base wall:** between the emitter (N) and the base (P). This is the wall that the tiny control current from pin 3 opens. When it opens, electrons flood from the emitter into the base and onward to the collector.
2. **Base–collector wall:** between the base (P) and the collector (N). The collector is at a higher voltage, which makes this wall wider. But that is actually helpful as it pulls electrons across once they have crossed the base. Electrons that make it through the base get swept into the collector by this wall's electric field.

When the transistor is off, both walls block electrons. No current flows from emitter to collector.

### Step by step wiring

1. **Place the transistor.** Push the three legs into three separate rows. Flat face toward you. Left leg = pin 1, middle leg = pin 2, right leg = pin 3.
![[ST1.jpg]]

2. **Pin 1 to GND.** Run a jumper wire from pin 1's row to the GND rail.
![[ST2.jpg]]

3. **Place the Input wire.** Put a jumper wire in pin 3 which is going to be our input wire. The results will depend on this jumper wire.
![[ST3.jpg]]
4. **Place the Resistor.** Put one leg in the +5 V rail. Put the other leg in an empty row. It does not matter which leg goes where as resistors work both ways.
![[ST4 1.jpg]]

5. **Place the LED.** Put the long leg in the same row as the resistor's free leg (not the +5 V end). Put the short leg in pin 2's row (the middle leg of the transistor).
![[ST5.jpg]]


6. Notice when the input wire is HIGH the LED lights up and as seen in the above picture when the input wire is at GND it does not light up.
![[ST6.jpg]]


That is it. Five things to place one is the transistor, the resistor, the LED, the GND wire on pin 1, and the input wire on pin 3.
## When pin 3 is at +5 V (LED turns on)

Here is what happens, following the electrons from GND to +5 V...
### The control current
1. Pin 3 is at +5 V. The 4.7 kΩ resistor inside the transistor connects pin 3 to the base.
2. The base is a P-type layer. The emitter is at 0 V (GND). The +5 V on pin 3 pulls electrons out of the base through the 4.7 kΩ resistor.
3. With electrons leaving, the base becomes slightly positive, about 0.7 V above the emitter.
4. That 0.7 V push is enough to shrink the emitter-base wall.
5. About 0.9 mA flows from pin 3 through the resistor into the base. This is the control current. It is small.

### The wall opens
6. The emitter-base wall is now low enough for the emitter's electrons to cross.
7. Electrons from GND pour into pin 1 (the emitter). They are pushed by the power supply.
8. They reach the lowered emitter-base wall and spill over into the base.

### Electrons cross the thin base
9. The base layer is extremely thin. Most electrons pass through it before they can fall into a hole.
10. A few electrons do fall into holes in the base. These are replaced by the control current from pin 3. This is why the control current must keep flowing as it replaces the electrons that the base captures.
11. For every electron that falls into a hole in the base, roughly 80 electrons make it through without being captured. This ratio is the current gain.

### Into the collector and out
12. The electrons that cross the base reach the base-collector boundary.
13. The collector (pin 2) is at a higher voltage (about 2.7 V in this circuit, because the LED and resistor connect it to +5 V). That positive voltage pulls the electrons across.
14. The electrons travel through the collector and exit pin 2.

### Through the LED
15. The electrons leave pin 2 and enter the LED's short leg (cathode, N side).
16. They pile up at the LED's internal wall.
17. The voltage across the LED is about 2 V which is enough to push them over.
18. They cross into the P side and fall into holes. Each electron releases energy as light. The LED glows.
19. The electrons exit through the LED's long leg (anode).

### Through the resistor
20. The electrons enter the 330 Ω resistor.
21. They bump through the resistor material, losing energy as heat.
22. They exit the resistor into the +5 V rail and return to the power supply.

### The complete electron path

```
GND → pin 1 (emitter) → base → collector → pin 2
    → LED short leg → LED (light!) → LED long leg
    → 330 Ω resistor → +5 V
```

About 9 mA flows through this path. The LED is on.

## When pin 3 is at GND (LED turns off)

### No control current
1. Pin 3 is at 0 V (GND). The emitter (pin 1) is also at 0 V.
2. There is no voltage difference between pin 3 and pin 1, so no current flows through the 4.7 kΩ resistor into the base.
3. The 47 kΩ resistor inside the transistor connects the base to the emitter. It drains any leftover charge from the base, making sure the base is at 0 V.

### The wall stays up
4. The base is at 0 V, same as the emitter. The emitter-base wall is at full height.
5. The emitter's electrons are stuck. They cannot climb over the wall.
6. A tiny leakage of about 0.5 µA trickles through which is far too small to light the LED or to matter.

### No current flows
7. With no electrons crossing from emitter to collector, pin 2 is not connected to pin 1.
8. The chain +5 V → resistor → LED → pin 2 → pin 1 → GND is broken at the transistor.
9. No electrons flow through the LED. The LED is off.

### What about the +5 V side?
10. The resistor still connects to +5 V on one end and the LED on the other. But the chain has no exit to GND (the transistor is blocking), so no current flows through the resistor either.
11. The voltage at pin 2 rises to about 5 V, since nothing is draining it. But that voltage has nowhere to push the current, because the transistor is an open switch.

## Why the resistor is where it is

### Its job...
The resistor limits how many electrons pass through the LED per second. Without it, the LED and the closed transistor together have very low resistance, and too much current would flow. The LED is rated for about 20 mA maximum. The 330 Ω resistor limits the current to about:

```
(5 V − 2 V − 0.2 V) / 330 Ω ≈ 8.5 mA
```

The 5 V is the supply. The 2 V is used by the LED. The 0.2 V is the small drop across the transistor when it is on. The rest (2.8 V) drops across the resistor.

### Does it matter which side of the LED the resistor is on?
No. The resistor and the LED are in series which means the same current flows through both. Whether the resistor comes before or after the LED, it limits the same current. These two chains carry exactly the same current:

```
+5 V → resistor → LED → pin 2    (resistor first)
+5 V → LED → resistor → pin 2    (LED first)
```

Just make sure the LED's long leg faces the +5 V side in both cases.

### So why not skip the resistor?
Without the resistor, the only things limiting the current are the LED's small internal resistance (a few ohms) and the transistor's small resistance when on. The current would spike to hundreds of milliamperes for a brief moment. The LED would burn out almost instantly.


## Why the LED's long leg must face +5 V

### The one-way rule
The LED is a diode. It conducts only when the long leg (anode, P side) is more positive than the short leg (cathode, N side). In our circuit:
- The long leg connects through the resistor to +5 V.
- The short leg connects to pin 2, which is near 0 V when the transistor is on.

The long leg is at a higher voltage than the short leg, so electrons flow from the short leg to the long leg, and the LED lights.

### What if we flip the LED?
If the long leg goes toward pin 2 and the short leg goes toward +5 V:
- The short leg (N side) is at +5 V.
- The long leg (P side) is near 0 V.

The N side is more positive than the P side. This makes the internal wall wider, not narrower. No electrons can cross. The LED stays dark no matter what pin 3 does. The LED is not damaged by this. It simply blocks current, like a closed valve.

## What happens if pin 3 is left unconnected
The 47 kΩ resistor inside the transistor connects the base to the emitter. When pin 3 is floating (not connected to anything), this resistor pulls the base down to the emitter's voltage 0 V. The transistor stays off, and the LED stays off. This is a safety feature of digital transistors. Without the 47 kΩ, a floating base could pick up stray electric fields from our hand or nearby wires, and the transistor might flicker on and off randomly.

## Conclusion
In this post we learnt how to make a transistor work and the entire physics which goes behind it. In the upcoming posts we will learn more about how we can use these transistors to build other logic gates! 
