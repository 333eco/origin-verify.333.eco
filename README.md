# @333eco/origin-verify

Checks a **B-Origin℠** record with no help from anyone: not from **HeartBank®**, not from a lookup service, and, with a saved pack, not from the network. No runtime dependencies. Runs in a browser or in Node.

A record is an entry in a public, append-only log at `log.333.eco`, made when a person signs a file with their passkey on `sign.333.eco`.

```sh
npx @333eco/origin-verify file picture.png    # finds the file's records by what it still is, and checks each one
npx @333eco/origin-verify record 0            # one record: signature, place in the tree, witnesses, clocks, Bitcoin
npx @333eco/origin-verify pack 0 record.json  # saves a pack
npx @333eco/origin-verify check record.json   # checks it, reading no network
npx @333eco/origin-verify audit               # the whole log, recomputed from its public tiles
```

```js
import { verifyPack, findRecords, hashFile } from "@333eco/origin-verify";
import trust from "@333eco/origin-verify/trust";

const result = await verifyPack(pack, trust);
```

## What a result means

Four states. Each stands alone and none implies another.

| state | it says | it rests on |
|---|---|---|
| `included` | this record is in the tree this checkpoint signs, and the log cannot later remove it unnoticed | the operator's keys and the Merkle proof |
| `witnessed` | enough outside witnesses cosigned the checkpoint | their signatures. ⚠️ False today: the log is on the Witness Network's testing list, not yet staging. Testing witnesses may cosign and `witnesses` names them, but they are not counted, because they may reset or disappear |
| `timestamped` | a checkpoint holding this record existed by this time | each authority's word, one per token |
| `bitcoin` | a checkpoint holding this record existed by this block | Bitcoin's proof of work |

**What a record does not say:** who imagined the work, or that one person holds one account. Without a signer's reveal it says *the operator witnessed this claim at this time and cannot later remove it*. With the reveal, *a passkey whose public key is given here signed exactly this claim*.

**Version-3 records** name their press, inside the log's signature: `press: { key: "passkey" }`, or for a key held by the B-PoH app
`{ key: "b-poh", unlock, shown, platform }` (how it was unlocked; whose screen showed the words; `android` or `ios`). A revealed press
must carry the origin its press allows: a press made in the app's own screen (`shown: "app"`) one of the trust file's `appOrigins`, in
its platform's form (`android:apk-key-hash:<…>` or `ios:app-id:<team>.<bundle>`) — none is listed yet, so such a reveal is refused
until the app ships — and every other press sign.333.eco's, including an Android app key pressed through the phone's passkey sheet,
whose origin the browser writes. An iPhone press is made only in the app's own screen and has no key statement: Apple's App Attest
vouched for the app, which vouched for the key. A `b-poh` record without `platform` (the sandbox's, before v1.11) reads as Android.
Version-2 records read exactly as before.

**Key statements and revocations** (b-poh-statements §5, §6.1). A press made with a B-PoH app key may travel with a *key statement*:
what sign.333.eco found, when the key was enrolled, about where the key lives and what unlocks it, signed by the key statement key
(the trust file's `keyStatementKeys`, never a record key). `checkKeyStatement(statement, entry, opening, trust, revocations)`, called
after `checkReveal` passed, answers for that press: `covered: true` (no revocation reaches the press's minute), `covered: false` with
both dates of the revocation that reaches it, or `covered: null` when the log was not read (never read as covered). It returns
`declared` apart from `attested`: a declared field is the app's word, and `sensorsPresent` lists sensors the phone HAS, never which one
unlocks the key. `findRevocations(get, size, trust)` reads the log's `revoke` entries; a holder's revocation reveals through
`checkReveal` like a record. None of it says who held the phone.

## Checking an agreement

`@333eco/origin-verify/agreement` implements b-poh-statements §3.4 (the `b-agreement/v1` text) and §9.6 (checking one).
`parseAgreement(text)` reads an agreement, an end or a notice, or throws the reason. `partyDigest(text, i)` is party `i`'s press (§3.4.2);
`matchCode(text)` is the 12-digit code both parties see, `matchShown(code, lang)` its grouped form. `checkAgreement({ statement, proofs, ends, notices, earlier }, { trust, get, size, waiting, lookup })`
returns a report of codes: `finding` (`both-pressed`, `offer-only`, `withdrawn-before-second`, `lapsed`, `not-confirmed`, `one-signer`, `no-press`,
`unavailable`, `unreadable`), per-party detail, facts beside the agreement in `also` (`both-ended`, `end-one-party`, `notice`, `withdrawal-after-both`,
`amendment-chain`), and `notChecked`.
It never says *valid*, *binding*, *verified*, *kept* or *broken*, and a log, waiting list or registry it cannot reach is `unavailable`, never read as fine.

## Finding a file after its metadata is gone

| field | what it is | survives |
|---|---|---|
| `sha256` | the exact bytes | nothing changing the file |
| `pixels` | SHA-256 of the decoded picture as RGB, alpha dropped; PNG only, decoded here byte for byte | stripping metadata, re-compressing a PNG |
| `phash` | 64 bits: over white, luma, an exact box filter to 8×8, each cell above the mean or not | JPEG, scaling. A hint that two pictures look alike, nothing more |

`findRecords` reads the public log directly, so nobody learns what you checked. JPEG and other decoders differ, so those files never get `pixels`.

⚠️ The DCT hash most people reach for fails on pixel art: half the coefficients of a mirror-symmetric sprite are near zero, so their bits are noise. Measured on 150 pictures × 5 re-encodings, 40 of them symmetric sprites: this hash finds 99.7% of the same picture within distance 8, with 0.8% of different pictures within 8.

## A proof inside the file

A pack can travel inside the PNG or JPEG it describes, so the file can be checked with nothing else and no network:

```js
import { embedPack, verifyFile } from "@333eco/origin-verify";
const carried = embedPack(fileBytes, pack);   // a copy with the proof inside; refuses a pack for any other file
const result = await verifyFile(carried, trust);
```

The proof sits in a private PNG chunk or in JPEG APP9 segments. The picture isn't touched, and taking the proof out gives back exactly the bytes that were signed, which is how a reader knows it belongs to this file. Embedding again replaces the proof, so a pack can be renewed as it gains its timestamps.

- A pack with an `opening` carries the passkey's signature. The file then proves a passkey signed it, and it shows that passkey's public key: anyone can link every file carrying the same key. Include one only if the signer chooses to.
- Most platforms strip or re-encode what they receive, and the proof goes with it. Then look the file up by what it still is, below.
- A carried proof is a snapshot. It can't say whether the signer withdrew the record later, so `verifyFile` reports `withdrawalChecked: false`. Only the log can answer that.

## A receipt inside the file

A record joins the log at its next checkpoint, so the moment a file is signed there is no proof yet, only the record, signed by the log's record key. A file can carry that:

```js
import { embedReceipt, verifyFile } from "@333eco/origin-verify";
const carried = embedReceipt(fileBytes, entry);   // `entry` is the signed record; refuses one for any other file
const { ok, receipt } = await verifyFile(carried, trust);   // ok is FALSE; receipt is { index, witnessedAt } when its signature is good
```

A receipt shows, with no network, that the log's record key signed for exactly this file, and when. It is not a proof that the record is in the log, so `ok` stays false. `embedPack` replaces it once the proof exists, and a receipt never replaces a proof.

## Honest limits

- `trust.mjs` pins the log's keys and the timestamp authorities' roots. If you got this package from somewhere you don't trust, nothing here helps. npm provenance links each version to this repository's source.
- A timestamp token's certificate is judged at the token's own time. Revocation isn't checked: that would need the network and the authority's cooperation.
- A Bitcoin header proves its own work, but its height is the word of whoever supplied it. The CLI asks blockstream.info; check against your own node if it matters.
- It verifies. It never grades a person or a work, and it has no opinion on whether something is genuine.

Your choice of CC0-1.0 or Apache-2.0 (see `LICENSE`).
