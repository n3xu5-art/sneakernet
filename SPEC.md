# Sneakernet bundle, folder, envelope, `sn` and QR and paper: specification (SN-1a, SN-1b, SN-1c, SN-2a, SN-10)

**The format has a home of its own:** [n3xu5-art/standards, `forks/sneakernet`](https://github.com/n3xu5-art/standards/tree/main/forks/sneakernet).
Build from that text, which has test files and a checker, and propose changes to the format there. This file says how the crates here do it, and
why. If the two differ, one of them is a bug.

This is what `sneakernet-bundle` and `sneakernet-folder` build and read today. The reasons are in n3xu5's
`docs/design/SNEAKERNET.md` (§3, §4.1). Where this text and the code disagree, the tests in `crates/*/tests` say which is right, and one
of them is a bug. The envelope (what is inside the payload) is §4 (SN-1b); the contact card, the safety number and the `sn` program are §5 and §6 (SN-1c); the QR and paper bearer is §7 (SN-2a); the drop blocks (§2.7) and the envelope's three tiers (§4.6) are SN-10.

The words "must" and "refused" are meant exactly: a reader that finds a bundle breaking a "must" refuses the **whole bundle** and says
which rule, using the name in the right-hand column of §2.2 (the `Refused` type). No refusal includes any of the bundle's bytes.

## 1. Overview

A Sneakernet bundle is a BPv7 bundle (RFC 9171) with a narrow profile, so that what a carrier of a stick, a sheet of paper or a radio link
can see of it is as little as BPv7 allows: that there is a bundle, how big it is, the day it was made (or nothing), how long it lives, and a
mailbox that means nothing to them.

- **One CBOR crate.** Bundles are read and written by `bp7` on `ciborium`. Until that change is released upstream, `bp7` comes from the
  n3xu5-art fork, branch `ciborium` (`serde_cbor` is unmaintained: RUSTSEC-2021-0127).
- **One way to write each bundle.** `decode` accepts a bundle only if writing it again gives exactly the bytes that were read (§2.4). A bundle
  has no second spelling, so nothing can hide in the choices an encoder has.
- **Sizes are capped before anything is read.** A bundle larger than the cap of its bearer is refused without being parsed (§2.3).
- **No cryptography here.** The payload is whatever the caller hands in; in practice, a sealed envelope.

## 2. The bundle

### 2.1 Layout

The bundle is one CBOR indefinite-length array (`9f` ... `ff`, RFC 9171 §4.1) of a primary block and then canonical blocks, in this order.

| Block | Fields | Value |
|---|---|---|
| Primary | version | 7 |
| | bundle processing flags | exactly `0x04`: must-not-fragment, and nothing else |
| | CRC type | 2 (CRC-32C), with the 4-byte CRC |
| | destination | `[1, "//sn/<service>"]`: a mailbox, or the group endpoint (§2.2) |
| | source | `dtn:none` (`[1, 0]`) |
| | report-to | `dtn:none` (`[1, 0]`) |
| | creation timestamp | `[ms, sequence]`: see below |
| | lifetime | milliseconds, at most 31,536,000,000 (365 days); 30 days (2,592,000,000) by default |
| Bundle Age (type 7, number 3) | age in ms | **only** when the creation time is 0; 0 when made |
| Hop Count (type 10, number 2) | `[limit, count]` | `[16, 0]` when made; the count never exceeds the limit |
| Postage (type 231, number 4) | 8 bytes: a nonce | **optional**; at most one (§2.7) |
| Delivery tag (type 232, number 5) | 16 bytes: a tag | **optional**; at most one (§2.7) |
| Payload (type 1, number 1) | the payload | **last**; exactly one |

All blocks other than the primary have block flags 0 and no CRC. The destination's scheme is `dtn`, node `sn`.

- **Mailbox.** `dtn://sn/` and 26 lowercase base32 letters (RFC 4648 alphabet `a-z2-7`, no padding) for 16 random bytes. The last
  letter's two unused bits must be zero, so every mailbox has one spelling. The group endpoint of blind bundles is `dtn://sn/~drop`.
- **Mailbox key.** `sn` makes each mailbox from a key it keeps: 32 random bytes, and the mailbox's 16 bytes are the first 16 of
  `SHA-256("sneakernet mailbox key v1" || 0x00 || key)`. Written `snkey:` and 52 base32 letters, the last letter's four unused bits zero. Every
  bundle shows its mailbox, so a mailbox alone proves nothing; a node (n3xu5, SNEAKERNET §5.4) registers a mailbox to a member only from its key.
  The key opens and signs nothing. Example: the key of bytes 0 to 31 is `snkey:aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq`, and its
  mailbox is `dtn://sn/lwyxzwwkg2h7axudj7oqpwc3v4`. A mailbox made before keys (a random token) still works; it just can't be registered.
- **Creation time.** Either **a day boundary**: midnight UTC, in milliseconds of DTN time (since 2000-01-01T00:00:00Z), so a multiple of
  86,400,000 and not 0; or **0, with a Bundle Age block**, for a bundle made with "no date". The sequence number is 32 random bits, so two
  bundles of the same day look nothing alike. A reader takes any number up to 64 bits, which writers used until 12-26: NASA's ION (4.2.0) keeps 32 and cuts a
  longer one short, so what comes out of it is another bundle, with another file name and its postage void.
- **No fragments.** The is-fragment flag is never set and there are no fragment fields.

### 2.2 The rules, and what is refused

| Rule | `Refused` |
|---|---|
| More bytes than the bearer's cap (checked before parsing) | `TooBig` |
| Not a BPv7 bundle (including bytes after the last `ff`) | `NotABundle` |
| Source isn't `dtn:none` | `HasSource` |
| Report-to isn't `dtn:none` | `HasReportTo` |
| The is-fragment flag is set | `IsFragment` |
| The must-not-fragment flag is not set | `MayFragment` |
| Any status-report flag is set (reception, forwarding, delivery, deletion, status time, application ack) | `StatusReportRequested` |
| Any other flag is set (including administrative record and the reserved bits) | `UnexpectedFlags` |
| The primary block's CRC type isn't CRC-32C | `NoPrimaryCrc` |
| The primary block's CRC-32C is wrong | `PrimaryCrcWrong` |
| The destination isn't a valid mailbox or `dtn://sn/~drop` | `BadDestination` |
| The creation time isn't 0 or a day boundary | `CreatedNotOnDay` |
| The creation time is 0 and there is no Bundle Age block | `NoAge` |
| The creation time is a day and there is a Bundle Age block | `AgeWithDate` |
| More than one Bundle Age block | `ManyAges` |
| The lifetime is over a year | `LifetimeTooLong` |
| No Hop Count block | `NoHopCount` |
| More than one Hop Count block | `ManyHopCounts` |
| The limit isn't 16 (or the block can't be read) | `HopLimit` |
| The count is over the limit | `HopsExceeded` |
| No payload block | `NoPayload` |
| More than one payload block | `ManyPayloads` |
| A postage block that isn't 8 bytes, or whose stamp is worth 0 bits (§2.7) | `BadPostage` |
| More than one postage block | `ManyPostages` |
| A delivery tag block that isn't 16 bytes | `BadTag` |
| More than one delivery tag block | `ManyTags` |
| A block of any other type | `OtherBlock` |
| The last block isn't the payload | `PayloadNotLast` |
| It came over a network with no date and an age over its lifetime (§2.8 only) | `Expired` |
| RFC 9171 finds it invalid in some other way (block numbers repeat, a block's CRC is wrong) | `Malformed` |
| Valid, but not exactly what this format writes (§2.4) | `NotCanonical` |

(`NoRandomness` is not a rule: it is what `Bundle::new` and `Mailbox::random` say when the system gives no random numbers. Nor is
`NotStamped`: it is what `Bundle::stamp` says when asked for 0 bits or more than `MAX_STAMP`, 32.)

A bundle that breaks several rules is refused for one of them; which one is not part of the format. `Bundle::new` applies the lifetime
and size rules too (`LifetimeTooLong`, `TooBig`), so what `new` returns always decodes.

### 2.3 Caps

| Bearer | Cap |
|---|---|
| Folder, and the internet and overlays | `FOLDER_CAP` = 16 MiB (16,777,216 bytes) |
| Radio | `RADIO_CAP` = 64 KiB (65,536 bytes) |

`decode(bytes, cap)` compares `bytes.len()` with `cap` before it reads a byte. A payload larger than the folder cap is refused by `new`.

### 2.4 One way to write it

After a bundle passes every rule above, `decode` writes it again and compares with what it read. If they differ it is refused as
`NotCanonical`. It also refuses a hop count or an age above 0, which only a Bundle Protocol node on the way would write (RFC 9171 §4.4.3, §5.4): what such a
node hands over is read by `from_network` (§2.8), never by `decode`. This keeps out, for instance, a definite-length outer array, a CRC on a block that has none here, non-shortest
integers and block flags that RFC 9171 allows but this format never writes.

### 2.5 What a carrier sees

The bytes of the bundle: its size, the day (or nothing), the lifetime, the mailbox (or that it is blind), 32 random bits of sequence
number (64 in older ones), how much postage it paid, and its delivery tag if it has one. Not who sent it, who it is for, what it is, how many recipients there
are, or the time of day. A node of a network sees more (§2.8). A public envelope (§4.6) is readable by anyone who looks: public means public.

### 2.6 Example

A dated bundle to the mailbox of the bytes 0 to 15 (`dtn://sn/aaaqeayeaudaocajbifqydiob4`), made on 2026-12-16 (day 9,846), sequence
number `0x0123456789abcdef` (64 bits, as older writers made them, so that every reader is tried on one), the default 30-day lifetime, payload `hello`. The test `crates/bundle/tests/spec_example.rs` builds
these bytes and fails if they change.

```
9f890704028201781f2f2f736e2f6161617165617965617564616f63616a626966717964696f6234820100820100821b000000c6115668001b0123456789abcdef1a9a7ec80044937c0b2f850a0200004382100085010100004568656c6c6fff
```

Taken apart:

```
9f                                    indefinite-length array: the bundle
  89                                  primary block: array of 9
    07                                  version 7
    04                                  flags: must not fragment
    02                                  CRC type 2: CRC-32C
    82 01 78 1f 2f2f736e2f...3462       destination [1, "//sn/aaaqeayeaudaocajbifqydiob4"]
    82 01 00                            source: dtn:none
    82 01 00                            report-to: dtn:none
    82 1b 000000c611566800              creation timestamp: [day 9846 in ms,
          1b 0123456789abcdef                                 sequence]
    1a 9a7ec800                         lifetime: 2,592,000,000 ms (30 days)
    44 937c0b2f                         CRC-32C (a byte string of 4)
  85 0a 02 00 00 43 82 10 00          hop count block: type 10, number 2, flags 0, no CRC, data [16, 0]
  85 01 01 00 00 45 68656c6c6f        payload block: type 1, number 1, flags 0, no CRC, data "hello"
ff                                    end of the array
```

### 2.7 The drop blocks (SN-10)

Two extension blocks make shared drops survivable (n3xu5-rs `docs/design/SNEAKERNET-DROPS.md` §4). Both are optional, of block types from
the range RFC 9171 §9.1 leaves for private use, with block flags 0 and no CRC like every block here, and both are refused whole when
malformed. Their data is raw bytes, not CBOR.

**Postage** (type 231) is a proof of work a full drop keeps bundles by: the most postage per byte stays. Its data is an 8-byte nonce. A
stamp is made over every field of the bundle that a carrier can't change without making another bundle, and none that changes on the way:

```
stamped = SHA-256( "sneakernet postage v1" || 0x00
                 || len(service) as 8 bytes, big-endian || service      the mailbox's 26 letters, or "~drop"
                 || creation time, 8 bytes, big-endian                 ms of DTN time (since 2000); 0 with no date
                 || sequence number, 8 bytes, big-endian
                 || lifetime in ms, 8 bytes, big-endian
                 || 0x01 || the 16-byte tag, or 0x00 when there is none
                 || SHA-256(payload) )
worth   = the leading zero bits of SHA-256( stamped || nonce )
```

The bundle's **postage** is `worth`, in bits; a bundle with no postage block has 0. A postage block worth 0 bits is refused (`BadPostage`):
it would be a second way to have none. Checking a stamp costs a hash of the payload and one of 40 bytes, so a handheld can check every
bundle on a drop. Making one worth `d` bits costs about `2^d` of the small hashes: a drop asks around 20 (about a second on a phone).
`Bundle::stamp(bits)` makes one, from a random nonce up; adding or changing the tag (`Bundle::with_tag`) takes any stamp away, since the
stamp is made over it.

*Why every field and not the payload and the day alone, as the design had it* (found in writing SN-10): over those two, one paid bundle
sent again with new sequence numbers would be many paid bundles, each with a file name of its own on a drop. The hop count and the age are
left out because a carrier that keeps the bundle whole never changes them; canonical writing (§2.4) fixes both at what `new` writes, so
every byte of a bundle is either under the stamp or fixed by the format.

*A vector*, computed apart from the code: the bundle of §2.6 with the tag of `r` = 32 zero bytes. The tag is
`815cdd6af1b88ae021f3156e94eb830e`, `stamped` is `c5acc8f67e33cd7770c27fb9abb2a5eca8b70cebbf4d2581767cb9a4021c8703`, and the first nonce
from 0 worth at least 8 bits is 10, worth exactly 8. The test `the_spec_vector` (in `crates/bundle/src/blocks.rs`) checks all three.

**The delivery tag** (type 232) lets every holder let a delivered bundle go. Its data is 16 bytes: the first 16 of
`SHA-256("sneakernet delivery tag v1" || 0x00 || r)`, where `r` is 32 random bytes the sender puts inside the envelope (`tag`, §4.2).
When the recipient opens it, their device later releases `r` (as an empty file named by its 64 lowercase hex digits in a drop's `tags/`,
SN-11), and anyone who sees `r` hashes it and drops the bundle whose tag it is. A reader releases `r` only if the bundle's tag is the
tag of `r`, and a sender makes a new `r` for each letter. A tag goes only on a private envelope to one other person:
a circle or the public would release it at the first reader (§4.6).

What a tag costs: a watcher at the drop where `r` appears learns that the bundle's recipient passed by. The device releases it at a later
stop among its next few, never at the drop it opened it at, and a person who says their drops are watched turns tags off (design §4.2).
The sender knows `r` too, so a sender who watches drops can learn where the recipient goes: that can't be helped, and is the reason tags
can be turned off.

A tagged or stamped bundle is read by a reader of SN-1a as `OtherBlock`: these blocks are new in SN-10.

*The numbers were 192 and 193 until 12-26.* dtn7-go and NASA's ION use those for blocks of their own, and dtn7-go refused a tagged or stamped bundle over it (tried with its
main branch at `49d9221`). No program had written either block, so nothing in use changed.

### 2.8 Across a Bundle Protocol network

A bundle as written here is a valid RFC 9171 bundle, and any node may pass it on. On the way each node may count its hop, raise the age and put on
blocks of its own (RFC 9171 §4.4, §5.4). `Bundle::from_network(bytes, cap)` undoes that and gives back the bundle its sender wrote, to the byte, so
that it has the same name in a folder. The rules are section 1.8 of the format's own text; the code does them so:

1. The size is compared with `cap` before anything is read.
2. The first block must be there byte for byte as this format writes it, since no node may change it (RFC 9171 §4.3.1): `PrimaryCrcWrong`,
   `NotCanonical`. A wrong checksum on any other block is `Malformed`, on one that will be dropped too.
3. Every block that isn't ours is dropped unread. Ours are the payload, the hop count, postage, the tag, and the age if the bundle has no date. Two kinds
   are refused and not dropped (`OtherBlock`): one whose flags say to delete the bundle if the block can't be processed, and a Block Confidentiality
   Block (type 12), which says that something in the bundle is still encrypted for the network.
4. An undated bundle whose age is over its lifetime is `Expired`. This is the only place that can be judged, because the age isn't kept.
5. The hop count (if it is within its limit) and the age go back to 0, our blocks get back their own numbers, flags and order and lose their checksums, and the
   result goes through `decode`, which has the last word on everything.

**Why a function of its own and not a more forgiving `decode`.** Between a stick, a folder and paper there is no node, so a bundle there that isn't as it was written was
changed by someone, and the one way to write it (§2.4) is what stops a mark from travelling with it. And what a network wrote on a bundle (which node had it last, how
many had it before, how long it took) must not reach whoever finds the stick it goes on to.

**What that costs.** The hop count and the age start over on each network, so they can't end a bundle that goes round between networks and sticks. The name can: it is the
same every time. A program that puts bundles from a folder on a network must remember the names it has put there and never put one there twice.

A node sees more than a carrier: who handed it the bundle, when, and how far it had come. The first node learns where it entered. Someone who mustn't be tied to a
bundle hands it over on a stick, or reaches that node through Tor or the like.

## 3. The folder

### 3.1 Layout

```
<dir>/
  README.txt            what this is and how to open it, in plain words
  bundles/
    <sha256>.bundle     one file per bundle
```

- A bundle's file name is the **SHA-256 of its bytes** in 64 lowercase hex digits, then `.bundle`. There are no other names and no
  dates. The file holds the bytes of §2 and nothing else.
- `dir` and `bundles` must be folders of their own, not links to folders.

### 3.2 Putting

`put(dir, &bundle)` makes `dir`, `bundles` and `README.txt` if they are missing and writes the bundle to a **new** file (`create_new`):
it never overwrites, follows no link, and an existing file of that name is `AlreadyThere`. It leaves an existing `README.txt` alone. It
returns the path of the file.

### 3.3 Taking

`take(dir, cap)` lists `bundles/` and, for each entry in name order, either returns the bundle with its path or names the entry in
`Skipped { name, why }`. It reads only entries whose name ends in `.bundle`, and only if the entry is a **regular file** (judged by
`lstat`, then again on what was opened, with `O_NOFOLLOW | O_NONBLOCK` on Unix, so a link put there in the meantime, or a pipe that would
never end, is not read), no larger than `cap` bytes, whose name is the SHA-256 of its content, and which `Bundle::decode(bytes, cap)`
accepts. Everything else is skipped: links, FIFOs, folders, oversized files, names that aren't bundle names, files whose name isn't the
hash of their content, and anything that doesn't decode (with the sentence of the `Refused`). A file is never opened if `lstat` says it
isn't a plain file, and never more than `cap + 1` bytes of one are read.

**When a drop is flooded** (found by `scripts/hostile-drop.sh`, 12-17: ten thousand empty files named `000…` once hid every real bundle,
because a take read the first 10,000 entries the folder listed): `take` lists at most `MAX_LISTED` = 200,000 names, then judges each by
name and `lstat` alone (64 lowercase hex digits and `.bundle`; a plain file of 1 byte to `cap`), and what fails is skipped without being
opened and without counting toward the take. Of what is left, at most `MAX_BUNDLES` = 10,000 are read; if there are more, which ones is
chosen afresh each take by a randomly keyed hash of the name, never by name or listing order, which the writer controls. Skipped entries
are named one by one up to `NAMED_PER_REASON` = 20 for each reason, then counted in one line ("9980 more files"). Postage
(n3xu5-rs `SNEAKERNET-DROPS.md` §4.1) is the fuller answer to a flood of well-formed junk.

`take` never deletes, renames or changes a file: a drop is shared, and what one person took is for the next to take too. Deciding what a
person has already seen belongs to the tool above it.

### 3.3a Plain files

The reading of §3.3 is also offered on its own, as `sneakernet_folder::plain`, for tools that read other files from a folder someone
else may have written (WebCraft's parcel is the first; SN-3a): `read_file(path, max)` reads a regular file judged twice as above, at
most `max` bytes, or gives `None` when nothing is there and `PlainError` (not a plain file, unreadable, too big) otherwise;
`write_new(path, bytes)` writes only a file that isn't there yet; `real_folder(dir)` says whether `dir` is a folder and not a link.

### 3.4 README.txt

Exactly this text (also `sneakernet_folder::README`; a test checks that it is plain ASCII and says what matters):

```
This folder holds Sneakernet bundles.

A Sneakernet bundle is an encrypted message or file. Nobody who only carries or copies this folder can read what is
in the bundles, or tell who wrote them or who they are for. That is on purpose.

It is safe to copy this whole folder, to put it on a stick or a shared drive, and to give it to someone else.
Please don't change or delete the files in the "bundles" folder: each one is named after what it holds, and the
program that opens them skips any that have been changed.

To open what is meant for you, run the Sneakernet program, `sn`, on your own computer and tell it to open this folder.
To leave something for someone, tell `sn` to send to this folder. You don't need an internet connection for either.
```

## 4. The envelope

A bundle's payload is one **envelope**: a binary OpenPGP message (RFC 9580), in one of three tiers (§4.6): public, circle or private. `sneakernet-seal` with its `secret` feature writes and
reads it (`envelope::seal`, `envelope::open`). The why is n3xu5-rs `docs/design/SNEAKERNET.md` §5.2; what changed from the design in the
review of SN-1b is said where it applies.

### 4.1 Layout

```
PKESK v3, key ID 0 (wildcard)     always 9, in random order: one for each recipient, one for the sender's own key,
PKESK v3, key ID 0 (wildcard)     and the rest to throwaway Curve25519 keys whose secrets are dropped at once
...
SEIPD v1, AES-256                 integrity-protected (MDC); partial lengths, chunk size chosen by the padding (4.3)
  One-Pass Signature              the sender's primary key, SHA-256, binary
  Literal Data                    no file name, no date; the inner part
  Signature
```

Every key sealed to must encrypt with **Curve25519** (ECDH, the kind version 4 keys made here and by GnuPG's defaults have), so that all
nine packets are the same kind and length and a carrier can tell neither whose keys open it nor how many. A key of another kind (RSA, NIST
curves) is refused with a message saying so. Nothing is compressed. Version 1 integrity protection and version 4 keys are what GnuPG 2.4
reads; version 2 (AEAD) follows the watch list (design §6).

### 4.2 The inner part

One CBOR map with text keys, in this order, written one way only (RFC 8949 §4.2.1 deterministic encoding: shortest lengths, definite
lengths), and nothing after it:

| Key | Type | Rule |
|---|---|---|
| `v` | unsigned | `1` |
| `app` | text | What it is for: 1 to 64 characters, a lowercase letter, then lowercase letters, digits, `.` and `-` |
| `id` | bytes (16) | Random; the reader's seen-set refuses it a second time |
| `to` | array of bytes (20 or 32) | The fingerprint of every key it was sealed to, the sender's own among them; 1 to 9, none twice |
| `reply` | text, optional | A mailbox to reply to: 1 to 64 printable ASCII characters |
| `re` | bytes (16), optional | The `id` this answers |
| `tag` | bytes (32), optional | The delivery tag's secret `r` (§2.7): only in a private envelope to one other person, and never beside `key` |
| `key` | bytes, optional | The signer's public key, a binary transferable public key (RFC 9580 §10.1), 1 to 8,192 bytes and at most 4 subkeys: in every public and circle envelope, never with `tag` (§4.6) |
| `body` | bytes | What it carries |
| `pad` | bytes, optional | Zeros; written by `seal`, may be absent from what other programs write |

A reader refuses anything else: another key, a key twice, a value of another type or outside its rule, another order, a longer encoding,
or anything after the map. (The time it was written is the signature's, not a field: the design had both.)

### 4.3 Padding

`pad` is sized so that the **whole message** is exactly one of these many bytes: 1, 2, 4, 8, 16, 32, 64, 128, 256 and 512 KiB, 1 MiB,
then each MiB from 2 to 15 (the design had doubling only to 64 KiB, and 16 MiB; 15 is the largest whose bundle fits a folder's 16 MiB). A
radio carries envelopes of 32 KiB or less. With the nine packets of 4.1, the size says nothing of how many it is for; it says which step
the body falls in.

Where a packet's length header grows by a byte, one more byte of `pad` adds two, so a length can be out of reach for one chunk size.
`seal` steps towards the length, tries every `pad` within 32 of where it lands, then the chunk sizes 512 KiB (rPGP's own), 512, 2048 and
8192 bytes in turn, then the next step: always bounded. The chunk size shows to a carrier; it is other than 512 KiB only when the
search had to fall back, which is rare and says little.

### 4.4 Opening

In order, and the first that fails is the answer:

| Check | Refused as |
|---|---|
| No larger than 15 MiB | `TooBig` |
| One of the reader's keys opens it whole, integrity check included (each key is tried against every packet) | `NotForYou` |
| It reads whole, and what it says once opened is at most 16 MiB | `Damaged` (or `TooBig`) |
| Exactly one signature: binary (a text signature treats line ends as one, so it would cover more than one inner part), SHA-256 or stronger, with a creation time, not past its own expiry | `NotSigned` |
| A contact's key made it | `UnknownSigner` |
| Exactly one contact's key that **may sign** made it: a primary key whose self-signature (the newest by then, or the newest there is) says it signs, or a subkey bound for signing that signs back that it belongs to the key (RFC 9580 §5.2.1); unrevoked; not expired at the time the signature claims. Someone who binds another's key to theirs can't sign back with it, so the claim never counts. | `SignerUnusable` (or `UnknownSigner` if two could) |
| The inner part follows 4.2 | `BadInner` |
| `to` names the key that opened it, and the signer's | `NotAddressedToYou` |
| Its `id` hasn't been seen | `Seen` |
| Its `app` is one the reader knows | `UnknownApp` |

rPGP checks the integrity as it decrypts, so an envelope changed on the way reads as `NotForYou`, not `Damaged`. Expiry is judged at the
time the signature claims, which the signer sets: the holder of an expired key can date a signature back. A revocation counts whatever the
date.

What GnuPG writes with `gpg --throw-keyids --sign --encrypt` (compressed, as it does) opens, and GnuPG opens what `seal` writes, holding
only the recipient's secret key, and finds the signature good. The test `gnupg_reads_envelopes_and_envelopes_read_gnupg` runs both, a
signing subkey GnuPG made, a NIST key refused for sealing, and a key GnuPG made and then revoked, on every check.

### 4.5 Keys

`secret::make_key` makes version 4 keys: Ed25519 to certify and sign, a Curve25519 subkey to encrypt to, each part protected with the
passphrase (AES-256, iterated and salted SHA-256). Keys GnuPG makes with its defaults work too. **Not post-quantum** (design §6): the
opt-in post-quantum keys are queue row 78, and will need their own packet kind in 4.1.

### 4.6 Tiers (SN-10)

Who may read is decided by the envelope alone (n3xu5-rs `docs/design/SNEAKERNET-DROPS.md` §3.5). All three are this one envelope;
`envelope::seal_for` takes the tier, and `envelope::seal` is the private one.

| Tier | Layout | `to` | `key` | Who opens it |
|---|---|---|---|---|
| **Public** | Not encrypted: One-Pass Signature, Literal Data, Signature, padded to a step (4.3) like the rest | The signer's fingerprint alone | Required | Anyone, with no key |
| **Circle** | As 4.1: nine packets, one to the circle's key, one to the sender's, seven to throwaway keys | The circle key's fingerprint and the sender's | Required | Whoever holds the circle's key |
| **Private** | As 4.1 | Each recipient's and the sender's | Never | The recipients, and the sender's own copy |

A circle's key is never its sender's own (`SendFault::OwnCircle`): that letter's inner part would be a public one's, and any member could
publish it as public. A reader refuses one opened by a circle key that is also its signer's.

A sender whose key is over 8 KiB or has more than 4 subkeys can't send public or circle letters (`SendFault::SignerKey`): every reader
would refuse to read the key.

**A circle's key** is one Curve25519 key that every member can open with, in one of two ways:

- **A key handed on** (by introduction, SNEAKERNET §5.3): an OpenPGP secret key like any other, protected by a passphrase, that every
  member holds (`Circle::of_key`).
- **A secret handed over in person** (by QR or NFC: the "link"): 32 random bytes (`HandedSecret`) that make the key (`Circle::handed`).
  The key is a version 4 ECDH Curve25519 key made at time 0, whose secret scalar is
  `SHA-256("sneakernet circle secret v1" || 0x00 || secret)`, clamped as X25519 clamps (RFC 7748 §5). The same secret always makes the
  same key and fingerprint.

*Why a key and not OpenPGP's passphrase packet, as the design had it* (found in writing SN-10): a symmetric-key session packet (RFC 9580
§5.3) looks nothing like the nine public-key ones, so a carrier would see which envelopes are for a circle by link. Made into a key, the
handed secret's packet is the same kind and length as every other, and a carrier still can't tell a letter from a newsletter. The cost is
that GnuPG can't open a circle letter from the secret alone, and nothing here exports a handed key for it (it has no User ID or
self-signature). A circle of a key handed on opens in GnuPG like any letter, given that key. A handed secret is 32 random bytes, never
made from a passphrase: nothing stretches it, so a letter sealed to its key would let anyone holding one test guesses offline.

*A vector*: the secret of 32 bytes of `0x42` makes the key whose fingerprint is `1F02148E885FA55E04D5316C68762CAB4273E829`, KDF SHA-256
and AES-128 (rPGP's defaults for the curve, as GnuPG's); its public point is checked against X25519 itself in the test
`a_handed_secret_makes_a_known_key`.

**Signers not met.** A private envelope must be signed by a contact (4.4). A public or circle one may be signed by someone the reader
hasn't met: it carries the signer's key, and the signature is judged against that key by every rule a contact's key is judged by. It is
used when no contact's key made the signature, or one did that may not sign (otherwise a contact who claimed a stranger's signing key
as a subkey of theirs could hide that stranger's letters). The
reader is told whether the signer was met (`Opened::met`) and must show "not met" with the fingerprint, never a name from a key it was
handed. If the carried key's fingerprint is a contact's but the contact's own copy didn't make the signature, it is refused
(`SignerUnusable`): the reader's copy may know of a revocation the carried one leaves out. The carried key is the whole public key,
User IDs and all: a public letter shows the name and address on its signer's key, and the program that sends one says so. Someone who holds a
contact's revoked key can bind its signing part under a new primary key and sign public or circle letters with it: they open as "not
met", under the new fingerprint, never as the contact's.

**Opening**, beside 4.4:

| Check | Refused as |
|---|---|
| Not encrypted: it is public, and no key is tried. Encrypted: the reader's own keys are tried first, then their circles' | `NotForYou` |
| A public or circle one carries `key`; any `key` carried is the signer's | `BadInner` |
| `tag` only in one opened with the reader's own key, and never beside `key` | `BadInner` |
| A public one's `to` is the signer's fingerprint alone; a circle one's names the circle's key and the signer, and the circle's key isn't the signer's | `NotAddressedToYou` |

So a letter can't move between tiers: a circle letter sealed again to a person doesn't name them; published, it names more than its
signer; a private letter published names its recipient; a public one sealed to a circle doesn't name the circle. What opened it is
`Opened::via` (public, which circle, or which of the reader's keys). Its tag's secret is `Opened::release`, given only when the reader
isn't the signer (a sender's own copy isn't a delivery); `Opened::header.tag` is always empty.

A public envelope written by GnuPG (`gpg --sign`, compressed as it does) over an inner part of 4.2 opens, and GnuPG verifies what
`seal_for` writes for the public: the test `gnupg_reads_public_letters_and_public_letters_read_gnupg`.

## 5. The contact card and the safety number

Two people who meet trade **cards**. A card is how one person gives the other a key and a mailbox, and the safety number is how the two of
them check that what each received is what the other gave.

### 5.1 The card

A card is a file, `<name>.sncard`, holding one CBOR map with text keys, in this order, written one way only (the same deterministic encoding
as the envelope's inner part, §4.2), and nothing after it:

| Key | Type | Rule |
|---|---|---|
| `v` | unsigned | `1` |
| `name` | text | What they call themselves: 1 to 64 characters, none a control character, and none that hides or reorders text (the bidirectional marks, embeddings and isolates, the zero-width characters, the byte order mark) |
| `mailbox` | text | `dtn://sn/` and 26 letters (§2.1). Never the group endpoint `dtn://sn/~drop`: a card gives a mailbox of its own |
| `key` | bytes | Their binary transferable public key (RFC 9580 §10.1), one key, as `Recipient::to_bytes` writes it and `Recipients::parse_binary` reads it |

A card is at most 64 KiB, checked before it is read. A reader refuses a card that is not a map of exactly those four keys in that order, that
has anything after the map, a name or mailbox outside its rule, a key that can't be read as one public key (or is a secret key), or that is
not exactly what writing it again gives (so a map of indefinite length, or an integer written longer than it needs, is refused). The mailbox in
a card is the one **its maker gave to the person it is for**: it is where that person sends, so each person is given a different one.

A reader that adds a contact also tries sealing an envelope to the card's key, and when that can't be done (an RSA key, a key that has expired or
was revoked) says why in the words of the seal crate, before anything is saved.

### 5.2 The safety number

The number is made from both cards, so that a swapped key or a swapped mailbox changes it:

1. For each person, a **pair**: the fingerprint bytes of their key (20 for a version 4 key), then the mailbox text of their card as UTF-8, each
   written as a 4-byte big-endian length and then the bytes. A pair can't be moved a byte to the right or left without changing.
2. The two pairs are sorted bytewise, so both people compute the same, and their SHA-256 is taken over the first pair and then the second.
3. It is shown as **6 groups of 5 digits**. Each group is 5 bytes of the hash, in order from the first, as a big-endian integer modulo 100,000,
   written with leading zeros (so the last two bytes of the 32 are not used).

Each person uses their own card (the fingerprint of their key and the mailbox they gave to that person) and the card they received. The two
people read their numbers to one another, in person or by a way they trust, and only if the numbers are the same do they keep one another.

## 6. `sn`

`sn` is the program two people use (`crates/sn`, package `sneakernet-cli`). It writes no cryptography: it calls `envelope::seal` and
`envelope::open` and `secret::make_key`, and the one hash it makes is the safety number's. It uses no network, and the gate checks that.

### 6.1 The store

A folder, `$SN_HOME` if that is set, else the data folder of the system (`$XDG_DATA_HOME`, or `~/.local/share`) and `sneakernet`. The folder is
mode 0700 and each file 0600, each written to a temporary file in the same folder and renamed into place. It holds plain files:

| File | Holds |
|---|---|
| `me.key` | The armoured secret key, protected by the passphrase (`secret::make_key`) |
| `me.pub` | Its public part |
| `me.name` | The name given to `sn id new`, which a card says |
| `mailboxes` | One line for each mailbox given out: `<mailbox> <contact name>` |
| `mailbox-keys` | One line for each mailbox given out with a key (§2.1): the key alone, with no contact name, so the file can be handed to a node as it is |
| `contacts/<name>.sncard` | Each contact's card, as received. A contact name is 1 to 32 characters: lowercase letters, digits and `-` |
| `seen` | The `id` of every envelope taken, one per line, in hexadecimal |
| `said-signature` | Present once the first `send` has said what a signature proves |
| `received/<YYYY-MM-DD>-<contact>-<n>/` | The files of one envelope taken, `n` counting up from 1 for the day and the contact |

There is one identity in this slice.

### 6.2 The commands

Each says what it did in plain sentences, with no colour and no emoji, and an error says what to do next. The exit status is 0 on success, 1 on a
refusal, and 2 on a mistake in the arguments. A key is never shown without "Not yet post-quantum.".

- **`sn id new <name>`** makes the key. It refuses if `me.key` exists, asks for the passphrase twice (at least `MIN_PASSPHRASE` characters), and
  shows the fingerprint in groups of four.
- **`sn card <contact> [-o <file>]`** makes a fresh mailbox for that contact from a fresh key (§2.1), records the key in `mailbox-keys` and the mailbox in `mailboxes`, and writes the card (by default
  `<name>-for-<contact>.sncard` in the current folder, the name with anything but letters, digits, `-` and `_` made a `-`). It never overwrites a
  file. A second card for the same contact makes a new mailbox; the old one still works until `sn contact add` is run, which uses the newest.
- **`sn contact add <contact> <card> [--yes]`** reads the card; refuses if no card was made for that contact; shows the name they gave themselves,
  their fingerprint, the safety number, and asks "Is the same number on both screens? (yes or no)". Only "yes" saves it; `--yes` skips the
  question and the number is still shown. It refuses the user's own key, a key already kept under another name, and a key that can't be sealed to.
- **`sn contacts`** lists the contacts with their fingerprints.
- **`sn send --to <contact>… --on <folder> <file>…`** puts the files in one body, a CBOR array of `{name, data}` maps (the base name of the file
  only), app `files`, with `reply` set to the mailbox given to that contact. It seals **one envelope for each recipient** (`to` names that
  contact alone, so recipients don't learn of each other) and puts each in a bundle to that contact's mailbox, lifetime 30 days, dated by the day.
  It says how many bundles went on the stick and how big each is. The first time, it says in words that a signature proves to the recipient who
  sent it, and would to anyone they show it to (design §5.2 step 5), and records that it did.
- **`sn send --drop --to <contact>… --on <folder> <file>…`** is the same, except that every bundle is addressed to the group endpoint
  `dtn://sn/~drop` (`Mailbox::BLIND`) and not to the contact's mailbox. The envelope is unchanged (`to` still names the one contact and `reply`
  is still the mailbox given to them, both inside the seal), so nothing written to the stick names the contact or their mailbox. What a carrier
  sees of such a bundle is what design §3.2 lists and no more: the day it was made, its lifetime, its size step, and that it is for the drop.
  It says that the bundles are addressed to the shared drop, so that whoever finds the stick can't tell whom they are for, and that each person
  who reads from the drop tries every bundle there and only the person each was sealed to can open it. Without `--drop` nothing changes.
- **`sn card <contact> --qr <dir>`**, **`sn qr write`**, **`sn qr show`** and **`sn qr read`** carry a bundle or a card by QR codes and paper, and are in §7.5.
- **`sn receive <file>… --into <folder>`** reads each file as a bundle that came over a Bundle Protocol network (`Bundle::from_network`, §2.8) and puts what its
  sender wrote in the folder with `folder::put`, ready for `sn take <folder>`. It needs no key. A bundle already there is said to be. A file that is
  refused is named with the reason and the rest go on; the exit status is then 1. How a node hands over a whole bundle is the node's own affair: `sn` speaks to none.
- **`sn take <folder> [--keep]`** reads the folder (`folder::take` at `FOLDER_CAP`). A bundle addressed to a mailbox the user gave out, or the group
  endpoint, is opened with the user's key, all the contacts, the app `files` and the seen-set. On success the `id` is written to `seen` **first**,
  then the files into a new `received/` folder, and the bundle is removed from the stick unless `--keep`. Every file name is cleaned: its base
  name only (after the last `/` or `\`), no control or hiding characters, no `..`, no leading `.`, at most 255 bytes, and never over another file
  (a second `a.txt` is `a (2).txt`). Bundles for other mailboxes are left and counted. A refusal is one sentence, the `Refused` text with the name
  of the bundle's file, never any content, and that bundle is left on the stick; so is one whose lifetime has run out, which is refused by name.
  A group-endpoint bundle that none of the user's keys opens is for someone else and counted as such, with no refusal and exit status 0, whether
  the user has contacts or none; one that opens but was signed by someone who isn't a contact is refused, as a mailbox bundle is. What the folder crate skipped is listed.
  The exit status is 1 if any bundle meant for the user was refused.

`take` opens against all the contacts at once (`Recipients::parse_contacts`, up to `MAX_CONTACTS`, 1024, each contact's key read on its own: read as one block, craft-openpgp stops at 16). Opening against them eight at a
time, as first built, let one contact's false claim to another's key, in an earlier eight, get that person's letters refused. `contact add`
asks the seal crate whether the key can be sealed to (`envelope::sealable`), in its own words, without sealing anything.

### 6.3 Passphrases

Typed on the terminal (`/dev/tty`) with echo off, or the first line of the file named by `--passphrase-file`, for scripts and the trial. Never an
environment variable and never an argument. It is held in a zeroizing string, and no message of `sn` repeats it.

### 6.4 The trial

`scripts/trial.sh` (`just trial`, and a job in CI) runs Alice, Bob and Carol in three rootless Podman containers of `debian:stable-slim` with
`--network none` and `sn` built on the host mounted read-only. Each has a folder of their own for `$SN_HOME`, and all share one folder as the
stick. The cards cross by the shared folder, standing in for meeting. It checks that both sides are shown the same safety number, that two files
come out byte for byte, that a reply goes back, that a bundle copied back onto the stick is refused as seen, and that a third person who traded
no card takes nothing and leaves the bundles where they were, and that a blind bundle sent with `--drop` holds no trace of the recipient's mailbox, is passed over by
a third person with exit 0, and is taken by the person it was sealed to. It exits non-zero at the first difference.

## 7. QR and paper (SN-2a)

A bundle or a contact card can cross a gap with no stick and no link: as codes on a screen that another machine's camera reads, or as printed pages.
`sneakernet-qr` (`crates/qr`) cuts a message into parts, draws each as a QR code, writes the pages, and reads parts back; `sn qr` (§7.5) is the way
people use it. The reasons are in n3xu5's `docs/design/SNEAKERNET.md` (§4, the bearer table, and §8.1). It uses `ur` 0.5 for the parts, `qrcode` and
`rqrr` for the codes, and `png` for pictures; the PDF is written by hand.

### 7.1 The parts

A message is the bytes of a `.bundle` or a `.sncard` file, as they are, and no more than **64 KiB** (`MAX_MESSAGE`, the cap of a radio bearer). More is
refused with a sentence, and so is nothing at all. A message is sent as Uniform Resources (Blockchain Commons BCR-2020-005, with the words of
BCR-2020-012):

- The UR type is `sn-bundle` for a bundle and `sn-card` for a contact card, in lower case.
- The message is cut into pieces of the same size, at most 200 bytes each by default (`DEFAULT_FRAGMENT`; an encoder takes 16 to 400). The first
  parts, as many as there are pieces, carry one piece each: the **pure parts**. The parts after them are **fountain parts**, each the exclusive or of
  some of the pieces, without end. A reader that has missed some parts finishes from any parts that give it every piece, in any order.
- A part is the text `ur:<type>/<n>-<count>/<fragment>`: its number, the number of pieces, and the fragment, with the cut-off message length and a
  checksum, in minimal Bytewords. Every part, even of a message of one piece, is of this form.
- Fountain parts are not free: a message of 328 pieces needs about 500 of the parts that arrive, in any order, and one of 40 needs about 60 to 80.

The decoder takes parts as text, in any case, in any order, and any number of times. It refuses, without changing what it holds:

- a part that is not of this form, whose type is neither of ours, or whose numbers don't fit;
- a part of the other kind than the first, or of another message than the first (a different count, length or checksum): "Read one message at a time";
- a part whose Bytewords don't check, which is **damaged**;
- a message of more than `MAX_SEQ_LEN` pieces (64 KiB divided by the smallest fragment, 16, so 4096), and a part over 1 KiB (`MAX_PART`) as text;
- more than eight times the count of different parts, which no honest sender needs.

It ends with the message, once every piece is known and the message checks against its checksum, or says how many pieces are known and how many different
parts it has had. It never panics on any string: a property test and the fuzz target `decode_part` say so.

### 7.2 Codes and pictures

A part is drawn in upper case, which is how UR meets QR's alphanumeric mode, at error correction level **M**, with a quiet zone of **4 modules**, black
on white. A picture (`qr::image`) is a grey-scale PNG with 6 pixels to a module. `qr::read` finds every code in a PNG picture and returns the text
of each. It reads a picture of up to 50 million pixels and 64 MiB; anything else it refuses with a sentence. A picture in which it finds nothing is
read again with each pixel the median of its neighbours (3 by 3, then 5 by 5), and at half its size, since a noisy camera speckles a picture and
a code reader samples one pixel to a module. Codes turned by 90 or 180 degrees, shrunk to 2 pixels a module, or with 2% of the pixels wrong are read,
as the tests show; a reader of pictures is as good as `rqrr`, though, and a code lost to speckle is lost.

### 7.3 Paper

`paper::pdf(parts, title)` writes a PDF 1.4 and `paper::text(parts)` the same parts as text.

- **Pages** are 210 by 279.4 mm (A4's width and US Letter's height). The content of a page is within 190 by 250 mm, centred, so a page prints whole on
  either size of paper. Each page holds two parts, the last page one if the count is odd.
- **Each part** is its code, drawn as filled squares in one vector path so that it prints sharp at any size, and under it the part as text in 9-point
  Courier: `ur:sn-bundle/3-7/` and then the fragment in **standard-style** Bytewords (four-letter words separated by spaces). Courier is one of the
  standard 14 fonts, so nothing is embedded and the text can be copied out of the file.
- **Each page** begins with its title, "Page n of m", and "Scan the codes in any order. If a code won't scan, type the words under it into
  `sn qr read --typed`."
- The document's `/Title` and `/Lang (en)` are set. The cross-reference table has exact offsets, and `qpdf --check` passes. Nothing on a page is
  conveyed by colour alone.
- **`paper::text`** gives each part as it is printed, its prefix and then its words on one line, one part to a paragraph, for a screen reader or for
  copying by hand. It is what `pages.txt` holds.

### 7.4 Typed words

`typed::to_part` takes a part as typed, its `ur:<type>/<n>-<count>/` and then standard Bytewords, in any case and with any spaces or line breaks, and
gives the minimal form the decoder reads. A word that is not one of the 256 Bytewords is refused by its number and the word, cut to 16 characters:
"word 12, 'abcd', isn't a Bytewords word." A mistake that is still a word is caught by the checksum at the end of the part. `typed::split` cuts a
whole text, such as `pages.txt`, into parts: a part starts at a word that begins with `ur:`.

### 7.5 `sn qr`

Nothing a command reads is run or opened: it is only decoded, and a bundle is checked with `Bundle::decode` and a card with `Card::decode` before it
is kept.

- **`sn qr write <file> <dir>`**: the file must end in `.bundle` or `.sncard` and must decode as one; a bundle of more than 64 KiB is refused with a
  sentence. `<dir>` must not exist or be empty. It writes `frames/0001.png`, `0002.png` and so on (the pure parts, then as many fountain parts again,
  so that a camera that misses some of a pass still finishes in the next), `pages.pdf` (the pure parts, titled "Sneakernet bundle" or "Sneakernet
  contact card", never with the file's name) and `pages.txt`, and says how many of each. Everything is made before anything is written.
- **`sn qr show <file>`**: says "Point the other machine's camera at this, or photograph it.", then plays the frames in the terminal as Unicode half
  blocks (`qrcode`'s dense renderer, drawn black on white by the terminal's own colours), about four a second and round and round, until Enter is
  pressed or the input ends (or Ctrl-C). It refuses with a sentence if the terminal is narrower, or shorter, than the code.
- **`sn qr read [--typed] <path>… [--into <folder>]`**: each path is a picture (PNG) or a folder of them, read in name order; with `--typed`, a text
  file (or a folder of them) of typed parts. Reading stops when the message is whole.
  - A **bundle** is put in `<folder>` with `folder::put`, ready for `sn take <folder>`; `--into` is needed for one. A bundle already there is said
    to be, and nothing is written.
  - A **card** is saved as `<its name>.sncard` in the current folder (the name as `sn card` makes a file name), never over a file, ready for `sn
    contact add`.
  - A **part of another kind or message** than the first is refused, and the exit status is 1.
  - Pictures that can't be read and codes that aren't Sneakernet parts are counted and left out. A typed part with a wrong word, or that doesn't
    check, is refused with its place, since someone typing can mend it.
  - If the message is **not whole**, it says how many pieces it has, from how many different parts, and about how many more are needed, and exits 1.
- **`sn card <contact> --qr <dir>`** makes the card as before and writes it as `sn qr write` does. The folder is checked first, so a refusal
  leaves no card and no mailbox behind.

### 7.6 What is not here

The camera and the screen of a sidecar, which read and show these codes on a phone or in WebCraft (SN-2b), are later, and will call this crate. A part
holds no cryptography: what is in a message is sealed by the envelope (§4), and the codes and pages show only that there is a message, and its size.
