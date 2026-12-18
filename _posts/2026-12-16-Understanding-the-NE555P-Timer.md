---
layout: single
title:  "Understanding the NE555P Timer"
categories: [Digital Logic Design]
date: 2026-12-16
classes: wide
tags:
  - Digital Logic Design
  - dld
  - Hardware
---

This guide walks you through building a blinking LED circuit using the NE555P timer chip on a breadboard. Every connection is explained not just what to connect, but why it needs to be connected that way.

## So what is a timer chip?
Before we get into the build, let's answer the basic question that what is this chip actually doing? A timer chip is a tiny machine that switches its output between two states which are HIGH (voltage on) and LOW (voltage off) over and over. That's it. It is an automatic switch.

We can do the same thing by hand. Take a wire, touch it to +5V and that's HIGH. Move it to ground and that's LOW. Touch it to +5V again. You are now a human timer. The problem is you can't do this precisely, you can't do it fast, and you'll get tired. The 555 timer chip replaces your hand. It switches between HIGH and LOW at a speed you choose, and it does it forever without getting tired.

**What controls the speed?**
The chip itself has no concept of time. It doesn't have a clock inside. Instead, it watches a capacitor charge and discharge. A capacitor is a tiny rechargeable bucket for electricity. It fills up slowly and drains slowly. How slowly depends on the resistors you connect to it.

Bigger resistors = slower filling = slower blinking. Bigger capacitor = bigger bucket = slower blinking. That's the entire principle.

**What is "astable mode"?**
The 555 can run in different modes. We are using **astable mode**, which means "never stable." The output keeps flipping between HIGH and LOW forever. It never settles. That's what makes the LED blink.

The other common mode is **monostable** ("one stable state"). In that mode, we press a button and the output goes HIGH for a set time, then goes back to LOW and stays there. Like a hallway light that turns on when you clap and turns off after 30 seconds. We are not using that mode.

**Why is it called the 555?**
Inside the chip, there are three 5 kΩ resistors connected in series. They divide the supply voltage into thirds (1/3 and 2/3). Those two voltage levels are the thresholds the chip uses to decide when to switch. Three fives. 555.

### What we are building and what we will need...
We are building a circuit that makes an LED blink on and off automatically, forever, without us touching anything. The chip that does this is the **NE555P**, also called the 555 timer. It is one of the most popular chips ever made. The 555 doesn't know how fast to blink on its own. You tell it the speed by choosing the right resistors and capacitor. Different values = different speeds.

## The 555 chip — pinout and orientation

The NE555P comes in a small black package with 8 legs (4 on each side) and a small **notch** or **dot** on one end. Hold the chip with the **notch at the top**. Pin 1 is in the **top-left corner**. 

```
         ┌──╮ ╭──┐
 GND   1 │  ╰─╯  │ 8  VCC
 TRIG  2 │       │ 7  DISCHARGE
 OUT   3 │  555  │ 6  THRESHOLD
 RESET 4 │       │ 5  CONTROL
         └───────┘
```

Here is what every pin does:
### Pin 1: GND
This is the ground pin. Every voltage inside the chip is measured from here, so it goes to the negative side of your supply.

### Pin 2: Trigger
Pin 2 watches a voltage. The moment that voltage drops below one third of the supply, the chip turns its output on (HIGH). Think of it as the start pin.

### Pin 3: Output
This is where the result comes out. It’s either HIGH (close to the supply voltage) or LOW (close to 0V). It can supply up to around 200mA, which is way more than an LED needs. This is where our LED will go.

### Pin 4: Reset
If this pin is pulled LOW, the chip drops whatever it’s doing and forces the output LOW. We don’t want random resets, so we tie it to HIGH and forget about it.

### Pin 5: Control voltage
This pin gives you direct access to the chip’s internal two thirds reference point. Putting a voltage here changes the levels the chip switches at. We aren’t using it in this circuit, so it stays unconnected. Some people put a small 10nF capacitor from pin 5 to ground to keep noise out, but the LED blinks fine without it.

### Pin 6: Threshold
Pin 6 is the partner of pin 2. It also watches a voltage, but it reacts when that voltage goes above two thirds of the supply. When that happens, the chip turns the output off (LOW). Think of it as the stop pin.

### Pin 7: Discharge
Inside the chip, pin 7 is connected to a transistor that works like a switch to ground. When the output is LOW, the switch closes and pin 7 is connected to ground. When the output is HIGH, the switch opens and pin 7 does nothing. We’ll use it to empty the capacitor.

### Pin 8: Vcc
This is the power pin. It goes to the positive side of your supply. The NE555 is happy with anything from 4.5V to 16V.

## What’s inside the chip
Inside the 555 there are three equal 5kΩ resistors connected in a chain between pin 8 and pin 1. They split the supply into two reference points, one at one third of Vcc and one at two thirds of Vcc. There are also two comparators. A comparator just looks at two voltages and tells you which one is bigger. One compares pin 6 against the two thirds point, and the other compares pin 2 against the one third point.

Both comparators feed a flip flop, which is a tiny memory cell that remembers the last thing it was told. The trigger side sets it and the threshold side resets it. The flip flop then drives the output on pin 3 and the discharge transistor on pin 7 at the same time. So the whole chip comes down to one rule. If pin 2 falls below one third of Vcc, the output goes HIGH and pin 7 lets go. If pin 6 rises above two thirds of Vcc, the output goes LOW and pin 7 connects to ground. Keep this in mind, because the whole blinking circuit is built around it.

## Step 1: Put the timer on the breadboard

Press the NE555 into the middle of the breadboard so it sits across the center gap, with pins 1 to 4 on one side and pins 5 to 8 on the other.
![[TIMER1 1.jpg]]
## Step 2: Connect pin 1 to GND

Run a jumper wire from pin 1’s row to the GND rail.
![[TIMER2 1.jpg]]
This gives the chip its ground reference. The comparators, the flip flop and the discharge transistor all depend on it, so nothing inside works without it. It’s also the path the capacitor’s charge finally takes when it empties out through pin 7.

## Step 3: Connect pin 2 and pin 6

Put a jumper wire between pin 2 and pin 6 so they’re joined together.
![[TIMER3.jpg]]
This is what makes the circuit run by itself. Pin 2 turns the output on when the voltage drops below one third of Vcc, and pin 6 turns it off when the voltage rises above two thirds. By joining them, both pins watch the exact same voltage, which will be the voltage on our capacitor.

As the capacitor charges up, pin 6 eventually switches the output off. As it drains, pin 2 eventually switches it back on. The chip keeps triggering itself again and again. This is called astable mode, which just means the output never settles in one state.

## Step 4: Connect a resistor to pin 3

Plug one leg of a resistor into pin 3’s row and the other leg into any free row on the breadboard.
![[TIMER4.jpg]]
Pin 3 can push out a lot of current, and an LED on its own will pull far more than it can handle and burn out. This resistor keeps the current at a safe level. With a 5V supply, 330Ω works well. With 9V, go up to 470Ω or 1kΩ.

## Step 5: Add the LED

Take the LED and put its long leg (the anode, the positive side) into the row where the resistor ended. Put the short leg (the cathode) into the GND rail.
![[TIMER5.jpg]]
Now when pin 3 goes HIGH, current flows from pin 3 through the resistor and the LED into ground, and the LED lights up. When pin 3 goes LOW, there’s nothing pushing current through, so the LED goes dark. The LED is basically a live display of what pin 3 is doing. If the LED goes in backwards it won’t light at all, so if nothing happens at the end, check this first.

## Step 6: Connect pin 4 to HIGH

Run a wire from pin 4 to the positive rail.
![[TIMER6.jpg]]
Pin 4 is the reset pin, and it works backwards: it resets the chip when it’s LOW. If you leave it floating, it can pick up noise and reset the chip at random, which makes the LED act strange or not blink at all. Tying it to HIGH keeps the chip running all the time.

## Step 7: Connect pin 8 to HIGH

Run a wire from pin 8 to the positive rail.
![[TIMER7.jpg]]
This powers the chip. It also sets the reference levels inside, since the one third and two thirds points are taken from whatever voltage sits on pin 8. That’s handy, because it means the blink speed stays almost the same whether you use 5V or 9V.

## Step 8: Place the capacitor

Put the capacitor on the breadboard with one leg in a free row and the other leg in the GND rail. If it’s an electrolytic capacitor, the leg on the striped side is negative and goes to GND. A 10µF capacitor is a good starting point.
![[TIMER8.jpg]]
The capacitor is what actually sets the timing. It slowly fills with charge and then empties, and the time that takes decides how fast the LED blinks. Its voltage is what pins 2 and 6 will be watching.

## Step 9: Add a resistor at the capacitor’s row

Put one leg of a resistor into the capacitor’s row (the one that isn’t GND) and the other leg into a free row. I’ll call this resistor R2. 100kΩ works well with a 10µF capacitor.
![[TIMER9.jpg]]
R2 does two jobs. When the capacitor is charging, current flows through R2 into it. When it’s discharging, the charge flows back out through R2 toward pin 7. So R2 affects both how long the LED stays on and how long it stays off.

## Step 10: Add a second resistor from R2 up to HIGH

In the row where R2 ended, plug in another resistor and put its other leg into the positive rail. I’ll call this one R1. 10kΩ is a good value.
![[TIMER10.jpg]]
R1 feeds the capacitor from the supply. When pin 7 lets go, current flows from HIGH through R1, then R2, and into the capacitor.

R1 also protects the chip. When pin 7 connects to ground, R1 is the only thing sitting between the positive rail and ground through that pin. Without it you’d short your supply straight through the discharge transistor and could damage the chip.

## Step 11: Wire the capacitor to pin 6

Run a jumper wire from the row where the capacitor and R2 meet to pin 6’s row.
![[TIMER11.jpg]]

![[TIMER12.jpg]]
Pin 6 is already joined to pin 2 from step 3, so now both pins see the capacitor’s voltage directly. This is how the chip knows when the capacitor is full (two thirds of Vcc) and when it’s empty (one third of Vcc).

## Step 12: Wire the point between the two resistors to pin 7

Run another jumper wire from the row where R1 and R2 meet to pin 7’s row.
![[TIMER13.jpg]]
This is the drain for the capacitor. When the output goes LOW, pin 7 connects to ground and the capacitor empties through R2 into pin 7. When the output goes HIGH, pin 7 lets go and the capacitor charges again through R1 and R2.

Putting pin 7 between the two resistors is what lets the capacitor drain through R2 alone, while R1 keeps the current from the supply under control.

## Step 13: Power it up and watch the LED blink

Turn on the supply and the LED starts blinking on its own.
![[TIMER14.gif]]

## How it works inside — the full cycle

The 555 has three things inside: two comparators (judges), one SR flip-flop (memory), and one transistor (drain switch). Here is exactly what happens, moment by moment.

**Moment 1 — Power on (capacitor at 0 V)**

The capacitor starts empty. Pin 2 sees 0 V. The lower comparator asks: "Is 0 V below 1.67 V?" Yes. It tells the flip-flop: SET. The output on pin 3 goes HIGH. LED turns on. The transistor at pin 7 turns OFF (disconnected from ground). Current starts flowing from +5 V through R1 and R2 into the capacitor.

**Moment 2 — Charging (capacitor rising, say 2.5 V)**

Pin 6 sees 2.5 V. Upper comparator asks: "Is 2.5 V above 3.33 V?" No. Does nothing. Pin 2 sees 2.5 V. Lower comparator asks: "Is 2.5 V below 1.67 V?" No. Does nothing. Both judges are silent. The flip-flop holds its current state (SET). The LED stays on. The capacitor keeps charging. This is the dead zone — between 1.67 V and 3.33 V, nobody cares.

**Moment 3 — Capacitor reaches 3.33 V**

Pin 6 sees 3.33 V. Upper comparator: "Is 3.33 V above 3.33 V?" Yes. It tells the flip-flop: RESET. Output goes LOW. LED turns off. Transistor at pin 7 turns ON (connected to ground). The capacitor now drains through R2 into pin 7.

**Moment 4 — Discharging (capacitor falling, say 2.0 V)**

Both judges are silent again (2.0 V is in the dead zone). Flip-flop holds RESET. LED stays off. Capacitor keeps draining.

**Moment 5 — Capacitor drops to 1.67 V**

Pin 2 sees 1.67 V. Lower comparator: "Is 1.67 V below 1.67 V?" Yes. It tells the flip-flop: SET. Output goes HIGH. LED turns on. Transistor turns OFF. Capacitor starts charging again through R1 + R2.

**Back to moment 2. Forever.**

The capacitor voltage swings between 1.67 V and 3.33 V endlessly. Each swing up = LED on. Each swing down = LED off. The two comparators take turns telling the flip-flop what to do. The flip-flop remembers the last instruction and holds it until the next one comes. The transistor on pin 7 opens and closes the drain in sync with the output.

Every part has one job. The resistors set the speed. The capacitor sets the rhythm. The comparators set the boundaries. The flip-flop remembers the state. The transistor controls the drain. Together, they blink.

## How to change the blinking speed

The formulas:

```
ON time (seconds)  = 0.693 x (R1 + R2) x C
OFF time (seconds) = 0.693 x R2 x C
Total cycle        = ON time + OFF time
Frequency (Hz)     = 1 / total cycle
```

Where R1 and R2 are in **ohms** and C is in **farads** (not microfarads — to convert, divide by 1,000,000. So 470 µF = 0.000470 F).

The number 0.693 is the natural logarithm of 2. It comes from the math of how capacitors charge exponentially. You don't need to understand it — just use it.

**What each part controls:**

**R1** only affects the ON time. Making R1 bigger makes the LED stay on longer, without changing how long it stays off. This is because R1 is only in the charging path, not the discharging path (remember, pin 7 bypasses R1 during discharge).

**R2** affects both ON and OFF time. It is in the charging path (R1 + R2) and the discharging path (R2 alone). Making R2 bigger makes both periods longer.

**C** affects everything equally. A bigger capacitor takes longer to charge and longer to discharge. It is the simplest way to change the overall speed without changing the duty cycle.

**Examples:**

|   |   |   |   |   |   |   |
|---|---|---|---|---|---|---|
|R1|R2|C|ON time|OFF time|Frequency|Visible?|
|1 kΩ|1 kΩ|470 µF|0.65 s|0.33 s|1.0 Hz|Clear blink|
|1 kΩ|1 kΩ|100 µF|0.14 s|0.07 s|4.8 Hz|Fast flicker|
|330 Ω|330 Ω|100 µF|0.046 s|0.023 s|14.5 Hz|Looks dim/steady|
|10 kΩ|68 kΩ|10 µF|0.54 s|0.47 s|1.0 Hz|Clear blink|
|10 kΩ|10 kΩ|470 µF|9.7 s|4.9 s|0.07 Hz|Very slow|

**Rules of thumb:**

- Want slower blinking? Use bigger resistors or a bigger capacitor.
- Want faster blinking? Use smaller resistors or a smaller capacitor.
- Want the LED on and off for equal times? Make R1 as small as possible compared to R2. The ON/OFF ratio approaches 50/50 as R1 approaches zero. But never make R1 actually zero — you need at least a small resistor to protect the chip from a short circuit through pin 7.
- Anything above about 10 Hz (10 blinks per second) looks like a steady dim glow to human eyes, not individual blinks.

**Online calculator:**

DigiKey provides a free [555 Timer Calculator](https://www.digikey.com/en/resources/conversion-calculators/conversion-calculator-555-timer) where you can enter your R1, R2 and C values and see the exact timing, duty cycle and frequency. Use it to plan your circuit before you build.

**Substitutions if you don't have the exact parts:**

You can use whatever resistors and capacitors you have. The circuit will oscillate with almost any values. The only differences are speed and duty cycle. Even two 330 Ω resistors with a 100 µF capacitor work — it just blinks faster than you can see. The important thing is that the chain is correct: +5V → R1 → pin 7 → R2 → capacitor → GND.
