# Meridian

Meridian is a free, local-first record for coaches — sessions,
leaders, and the evidence of a coaching practice, kept on the
coach's own device. It has no accounts and no server holding
coaching records.

**The app:** https://meridian-coaching.app

## What this repository is

This repository exists so that Meridian's claims about protecting
that record can be **checked**, not merely believed.

- **[How Meridian Seals Your Record](design-note.md)** — a design
  note in two layers: plain language first, the technical
  specification below it, including exactly what the seal does not
  protect against.
- **vault-crypto.js** — the cryptography module itself, byte for
  byte identical to the file the live app serves. The design note
  explains how to hash the live file and compare it with the copy
  here.
- **[NOTICE](NOTICE.md)** — all rights reserved. Reading,
  downloading to verify, and quoting with attribution are
  permitted; nothing else is.

© The Meridian project. All rights reserved.
