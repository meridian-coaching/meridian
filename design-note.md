# How Meridian Seals Your Record

*A design note, published so that anyone can check what Meridian
claims against what Meridian does. The cryptography module described
here is published alongside this note, byte for byte identical to
the file the live app serves — see "How to verify" below.*

*© The Meridian project. All rights reserved — see the NOTICE file
in this repository for the one permission granted (verification)
and everything withheld.*

---

## In plain language

Meridian keeps your coaching record on your own device. There is no
Meridian account and no Meridian server holding your leaders or your
sessions. If you choose a password, Meridian seals your record with
it — on this device, and on every copy Meridian itself makes: the
backup file you download, and the sync copies, if you use them.

**What the seal protects against.** Someone who gets hold of a copy
you kept somewhere — a backup file on a lost drive, a copy in cloud
storage that was breached, a machine you parted with — cannot read
it. Without your password, a sealed copy is noise.

**What it does not protect against.**

- *Your device, while Meridian is open.* While Meridian is unlocked
  — and for a short quiet window after use, so that reloading the
  page doesn't lock you out — the record on that device is open to
  whoever holds the device. Lock Meridian, and the seal is the only
  way in.
- *Having no password.* The password is yours to choose or decline.
  Without one, every copy is readable by anyone who has access to
  wherever you keep it. Meridian tells you this in the app, and it
  is simply true.
- *Copies you make on purpose.* A calendar file, a spreadsheet, a
  printed report — these are plain because the tools they are made
  for must read them. (Calendar files offer a privacy shield that
  leaves the leader's name out.)
- *A forgotten password.* There is no recovery and no back door,
  by design. A sealed record with a lost password is lost. Choose
  a passphrase of several words, used nowhere else, and keep it
  somewhere safe.

**What a sealed copy still shows.** That it is a Meridian copy,
when it was made, and roughly how much it holds. Never what it
holds.

**Older copies.** A seal made by an older Meridian was made at the
strength of its day; it still opens, and setting or changing your
password brings everything to today's strength. A copy made while
no password stood was never sealed, and setting a password later
does not reach back and seal it.

---

## The technical specification

Everything below was established by an audit of the live code on
2026-12-07; the module published with this note is the code that
was audited.

**Primitives.** AES-256-GCM (authenticated encryption) via the Web
Crypto API. No third-party cryptography, no dependencies.

**Key derivation.** PBKDF2 with SHA-256 at **600,000 iterations**;
salt 16 random bytes per seal. Seals created by earlier versions
used 150,000 iterations and are honoured at their stored count on
unlock; re-setting the password re-derives at 600,000.

**Per-write practice.** A fresh 12-byte random IV for every
encryption. Every ciphertext is bound by GCM additional data to
the home it belongs to — `meridian-idb:<store>` for the local
database, `meridian-file:v2` for backup files,
`meridian-cloud:<bucket>:<record id>` for Firebase sync, a fixed
context for the Google Drive snapshot — so an envelope moved to a
different home does not decrypt. Envelope format tag:
`meridian-aesgcm-v1`.

**The passphrase.** Never stored, transmitted, or logged. The
device proves a password by decrypting a verifier — a known
plaintext sealed under the derived key at the moment the password
was set. Minimum length 10 characters. Changing the password builds
a fresh salt, key and verifier, and the records are re-encrypted
under the new key before the change commits.

**At rest (this device).** Leaders and sessions are stored in
IndexedDB only as envelopes when a password stands; the write path
refuses plaintext while a seal is enabled. A record-count manifest
is itself encrypted and written atomically with the records; on
unlock the counts are verified, and a short return is refused
rather than opened short. One deliberate exception: inside the
idle window (15 minutes of quiet, or while a session timer runs),
the derived session key — never the passphrase — rests in local
storage so a page reload is not a lockout. Every true lock wipes
it. It never leaves the device and is carried by no copy.

**Copies.** A locked vault exports nothing and syncs nothing —
there is no plaintext fallback on any route.

- *Backup file (.meridian):* the whole payload (leaders, sessions,
  preferences) as a single envelope; the file carries the public
  derivation parameters so it can be opened on another device with
  the passphrase. Locked: export is refused.
- *Firebase sync:* each record travels as its own envelope; the
  stored document carries only the record id, its update time, and
  the envelope. Access is restricted to the owner's own signed-in,
  email-verified account, isolated by user id, under fail-closed
  rules.
- *Google Drive sync:* the whole snapshot as a single envelope in
  the coach's own Drive. Whether a copy may impose its seal on a
  receiving device is decided by comparing *password decisions*
  (when each device last set or removed its password), never mere
  arrival order — a stale copy cannot resurrect a removed password
  or strip a set one.

**Without a password.** Every store and every copy is plain JSON,
flagged as unencrypted wherever the format has a flag. This is the
documented, in-app-stated behaviour — the seal follows the
password.

## How to verify

The file `vault-crypto.js` in this repository is the exact file the
live app serves. To check:

1. Save the live file:
   `https://meridian-coaching.app/js/vault-crypto.js`
2. Hash it (SHA-256) — `sha256sum`, `Get-FileHash`, or any
   equivalent tool.
3. Compare with the copy here. As of the build current at this
   note's audit (Meridian v330), the SHA-256 is:

   `a48732eef18bd0753403951795c48d9b9172bf1a9e2f833b1de732690ef28147`

If the live hash ever differs from this repository, the app has
been rebuilt since the note was published — the note is refreshed
with each release that touches the seal, and the repository history
shows every version of both files.
