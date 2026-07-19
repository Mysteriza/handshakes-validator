# Handshake Validator

A tool that checks if your WiFi capture files (`.pcap`) have everything needed to crack the password.

---

## What is this?

Imagine you and your friend have a **secret handshake** to enter a clubhouse.

- **You** knock on the door: *"knock knock"* — that is **M1**
- **Your friend** knocks back: *"who is there?"* — that is **M2**
- **You** say: *"it's me, here is my secret code"* — that is **M3**
- **Your friend** says: *"ok come in!"* — that is **M4**

This tool checks whether the **knock-knock (M1)** and the **who-is-there (M2)** are recorded in your file. If both are there, the password can be cracked. If not, the file is useless.

**M3 and M4 are just extra chatting** — nice to have, but not needed.

---

## Quick Start

```bash
# 1. Create a virtual environment
python -m venv .venv

# 2. Activate venv (Windows: .venv\Scripts\activate | Mac/Linux: source .venv/bin/activate)
.venv\Scripts\activate

# 3. Install requirements
pip install -r requirements.txt

# 4. Run the app
python main.py
```

---

## What the output means (dummy-proof)

### The checklist

```
✓  M1 — first knock from the router
✓  M2 — response from your phone/laptop
✗  M3 — router says "ok" (optional, not here)
✗  M4 — phone says "got it" (optional, not here)
────────────────────────
✓ VALID  Ready for cracking (M1 + M2 present)
```

Green check = present. Red cross = not present.

### The network info

```
▸ SSID (WiFi name)          : Kosan bu nata
▸ BSSID (router MAC)        : 68:f5:43:f3:a7:78
▸ STA (client/phone MAC)    : 48:8f:4c:fd:d3:74
▸ File size                 : 0.6 KB
```

Just tells you **which WiFi network** this capture belongs to, and **which devices** were talking.

### The message details

```
M1 (router → client, contains ANonce)  [+0.0 ms]
   ▸ From           : 68:f5:43:f3:a7:78
   ▸ To             : 48:8f:4c:fd:d3:74
   ▸ Key type       : Pairwise
   ▸ Cipher version : 2 (HMAC-SHA1-128+AES-128)
   ▸ Flags          : ACK=1 MIC=0 INST=0 SEC=0
   ▸ Replay counter : 1
   ▸ ANonce         : fbc1790eaf07144e...700c96ef5b84aace (random number from router)
   ▸ Key length     : 16
   ▸ Key data       : 0 bytes
```

| What you see | What it really means |
|--------------|----------------------|
| `M1 (router → client)` | Message 1 — the router is talking to your phone |
| `[+0.0 ms]` | How long after the first packet this happened. 0.0 ms = this was the first thing recorded |
| `From` | The **sender's address**. Like a license plate for a device |
| `To` | The **receiver's address** |
| `Key type: Pairwise` | "This is a private conversation between the router and one device" (not a broadcast to everyone) |
| `Cipher version: 2` | **WPA2** encryption — the most common type. Version 1 = old WPA, Version 3 = newest WPA2 |
| `Flags` | Technical checkboxes. ACK=1 means "I am sending this". MIC=1 means "I included a password proof" |
| `Replay counter: 1` | A tag to stop bad guys from re-using old messages. Starts at 1 and goes up |
| `ANonce` | A random number the router created. Like a secret ingredient |
| `SNonce` | A random number your phone created. Another secret ingredient |
| `MIC` | A fingerprint made from the password. If this is not all zeros, the phone proved it knew the password. **Cracking tools attack this** |
| `Key length: 16` | 16 = 128-bit AES key (standard for WPA2) |
| `Key data` | Extra info attached to the message (usually empty or small) |

### M2 details

```
M2 (client → router, contains SNonce + MIC)  [+16.8 ms]
   ▸ From           : 48:8f:4c:fd:d3:74
   ▸ To             : 68:f5:43:f3:a7:78
   ▸ ...
   ▸ SNonce         : dd269450c3800dda...fde53a582d0d2023 (random number from client)
   ▸ MIC            : 60e1c81769def9cae7da6893574db88b (proof of password knowledge)
```

Same fields as M1, but now **the client (phone) is talking back to the router**. The big difference is:

- **SNonce** = the phone's random number
- **MIC** = the password fingerprint. If this has a value (not all zeros), the phone knew the password. **This is the most important piece** — cracking tools try passwords until they find one that produces the same MIC.

---

## Why M1 + M2 is all you need

To bake a cake you need:
- Sugar (ANonce from M1)
- Flour (SNonce from M2)
- An oven temperature (Router MAC)
- A timer (Client MAC)
- **The secret recipe** (the WiFi password)

Cracking tools try many secret recipes, bake the cake, and check if it tastes the same as the MIC. If it does — they found the password.

M3 and M4 are just the router and phone saying "yum, good cake" — not needed for the recipe.

---

## Project structure

```
handshakes-validator/
├── main.py            # the program
├── requirements.txt   # list of ingredients (scapy, colorama)
├── README.md          # this file
├── .venv/             # virtual kitchen
└── handshakes/        # put your .pcap files here
```
