// B-Agreement (b-poh-statements §3.4, §9.6). The vectors are the spec's own; the parser's cases are data in agreement-cases.mjs; each row of §9.6's
// table is built on a synthetic log (records the log's key signed, openings made by software passkeys, a registry that answers as §7.3 says) with a
// CONTROL beside it: the same world with the one thing changed back, which must come out fine. ⛔ Every guard has a case that fails without it.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomBytes, sign as nodeSign } from "node:crypto";
import trust from "../trust.mjs";
import { canonical } from "../index.mjs";
import { checkAgreement, matchCode, matchShown, parseAgreement, partyClaim, partyDigest, partyPreimage, timeOf } from "../agreement.mjs";
import { ACCEPTED, REFUSED, STRICTER, EXAMPLE, endOf, noticeOf } from "./agreement-cases.mjs";

const sha = (...p) => { const h = createHash("sha256"); for (const x of p) h.update(x); return h.digest(); };
const hexOf = (s) => sha(Buffer.from(s)).toString("hex");
const b64u = (b) => Buffer.from(b).toString("base64url");
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const lp = (b) => Buffer.concat([u32(b.length), b]);
const cbor = (pairs) => Buffer.concat([Buffer.from([0xa0 | pairs.length]), ...pairs.flatMap(([k, v]) => [
    Buffer.from([k >= 0 ? k : 0x20 | (-1 - k)]), Buffer.isBuffer(v) ? Buffer.concat([Buffer.from([0x58, v.length]), v]) : Buffer.from([v >= 0 ? v : 0x20 | (-1 - v)])])]);

// ── §3.4.3's vectors, exactly ────────────────────────────────────────────────────────────────────────────────────────────
test("KNOWN ANSWER: §3.4.3's statement is 556 bytes, and its hash, party 1's 57 bytes, d_1 and d_2 are the published ones", () => {
    assert.equal(Buffer.byteLength(EXAMPLE), 556);
    assert.equal(hexOf(EXAMPLE), "40d0d240712672c7333082d061e760bd90051d92e749334648ef07dfa1a48a7d");
    assert.equal(Buffer.from(partyPreimage(EXAMPLE, 1)).toString("hex"), "622d61677265656d656e742f76312f7061727479000000000140d0d240712672c7333082d061e760bd90051d92e749334648ef07dfa1a48a7d");
    assert.equal(partyDigest(EXAMPLE, 1), "3f4972e9359ab0794bef47edc6d0860389cd9382251b21886618279806c779d6");
    assert.equal(partyDigest(EXAMPLE, 2), "fc40f3c7ded70803ed639b0f376ac452c34a500fc002a24f9e903214b47fc6e3");
    for (const s of [EXAMPLE, endOf("0".repeat(64))]) for (const i of [1, 2]) assert.equal(partyPreimage(s, i).length, 57);
    assert.throws(() => partyPreimage(EXAMPLE, 3)); assert.throws(() => partyDigest(EXAMPLE, 0));
});
test("KNOWN ANSWER: §3.4.3's end statement (agreement: the hash above, salt ffeeddcc…, the reason) and its two fingerprints", () => {
    const end = endOf(hexOf(EXAMPLE));
    assert.equal(hexOf(end), "4f2549a7ec00d14c0dc904aa6270c78bb69b8922550311128a611cb1c7d11149");
    assert.equal(partyDigest(end, 1), "fb26386489d23a8ea0de8dbf7152b29387da23d8d99fd5766f52259c40c2d2b5");
    assert.equal(partyDigest(end, 2), "fb5d81773713c33af5cc74dcac8e74491b80c01b87c3461ead9414bf83a8bf36");
    assert.equal(parseAgreement(end).kind, "b-agreement-end/v1");
});
test("the claim is fixed in every field but the fingerprint", () => {
    assert.deepEqual(partyClaim("ab".repeat(32)), { v: 2, sha256: "ab".repeat(32), mime: "application/octet-stream", bytes: 57, source: "digitalCreation", tool: "agreement.333.eco", declared: true });
});

// ── the match code ───────────────────────────────────────────────────────────────────────────────────────────────────────
test("KNOWN ANSWER: the match code of §3.4.3's statement, and of the same text with USD 121", () => {
    assert.equal(matchCode(EXAMPLE), "462410461438");
    assert.equal(matchCode(EXAMPLE.replace("USD 120", "USD 121")), "740725415793");
    assert.match(matchCode(EXAMPLE), /^\d{12}$/);
});
test("the match code is zero-padded to 12 digits (a text whose number is small) and its shown form is four groups of three; Khmer numerals for km", () => {
    // a salt search for a code under 10^11, so the padding is seen; the search is deterministic
    let hit;
    for (let n = 0; n < 4000 && !hit; n++) { const s = EXAMPLE.replace("00112233445566778899aabbccddeeff", n.toString(16).padStart(32, "0")); if (matchCode(s).startsWith("0")) hit = matchCode(s); }
    assert.ok(hit && hit.length === 12, "a code starting with 0 keeps its length");
    assert.equal(matchShown("462410461438", "en"), "462 410 461 438");
    assert.equal(matchShown("462410461438"), "462 410 461 438");
    const KHMER = "462 410 461 438".replace(/\d/g, (d) => String.fromCodePoint(0x17E0 + Number(d)));
    assert.equal(matchShown("462410461438", "km"), KHMER); assert.equal(KHMER.codePointAt(0), 0x17E4);
    assert.equal(matchShown("012345678901", "km").length, 15);
    assert.throws(() => matchShown("1234"));
});

// ── the parser ───────────────────────────────────────────────────────────────────────────────────────────────────────────
test("CONTROL: every accepted case parses", () => { for (const [name, t] of ACCEPTED) assert.doesNotThrow(() => parseAgreement(t), name); });
test("every refused case is refused, FOR ITS REASON", () => {
    for (const [name, t, why] of REFUSED) {
        let said = null; try { parseAgreement(t); } catch (e) { said = e.message; }
        assert.ok(said !== null, `${name}: accepted`);
        assert.match(said, why, `${name}: refused for the wrong reason`);
    }
});
test("where this parser is stricter than the two others: impossible times and text no UTF-8 file holds", () => {
    for (const [name, t, why] of STRICTER) assert.throws(() => parseAgreement(t), why, name);
    assert.doesNotThrow(() => parseAgreement(EXAMPLE.replace("2027-01-15T12:00Z", "2028-02-29T12:00Z")), "a real leap day");
    assert.throws(() => parseAgreement(EXAMPLE.replace("2027-01-15T12:00Z", "2027-02-29T12:00Z")), /not a time/, "not a leap year");
});
test("the parsed parts of §3.4.3's example", () => {
    const a = parseAgreement(EXAMPLE);
    assert.deepEqual(a.parties.map((p) => p.id), ["B:7K3M-9XD2-QH4N", "#examplecafe"]);
    assert.equal(a.parties[1].signer, "@example"); assert.equal(a.parties[1].role, "owner");
    assert.equal(a.openUntil, "2027-01-15T12:00Z"); assert.equal(a.blocks.length, 3); assert.equal(a.blocks[0].body.length, 2);
});
test("timeOf: minutes, seconds and milliseconds as times; anything else is NaN", () => {
    assert.equal(timeOf("2026-12-03T10:00Z"), Date.UTC(2026, 11, 3, 10, 0));
    assert.equal(timeOf("2026-12-03T10:00:30.500Z"), Date.UTC(2026, 11, 3, 10, 0, 30, 500));
    for (const bad of ["2026-12-03", "2026-12-03T10:00", "2026-12-03T10:60Z", "2026-02-30T10:00Z", "2026-12-03T24:00Z", null, 5]) assert.ok(Number.isNaN(timeOf(bad)), String(bad));
});

// ── a synthetic world ────────────────────────────────────────────────────────────────────────────────────────────────────
const RK = generateKeyPairSync("ec", { namedCurve: "P-256" }), KID = "rk-agr";
const TRUST = { ...trust, recordKeys: { ...trust.recordKeys, [KID]: RK.publicKey.export({ format: "der", type: "spki" }).toString("base64") } };
const signed = (e, key = RK.privateKey) => {
    const body = { ...e }; delete body.witnessSig;
    return { ...body, witnessSig: b64u(nodeSign("sha256", Buffer.concat([Buffer.from(`b-origin/${e.t}/v${e.v}\0`), Buffer.from(canonical(body))]), { key, dsaEncoding: "ieee-p1363" })) };
};
/** A passkey (software) and the press it makes over a claim: the record's body and the opening, as sign.333.eco would return them. */
const passkey = () => { const k = generateKeyPairSync("ec", { namedCurve: "P-256" }), jwk = k.publicKey.export({ format: "jwk" }); return { ...k, cose: cbor([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x, "base64url")], [-3, Buffer.from(jwk.y, "base64url")]]) }; };
const ANA = passkey(), BEN = passkey(), EVE = passkey();
const keyOf = (k) => b64u(k.cose);
function press(claim, k) {
    const nonce = randomBytes(32), salt = randomBytes(16);
    const claimCommitment = b64u(sha(Buffer.from("b-origin/claim/v1\0"), nonce, sha(Buffer.from(canonical(claim)))));
    const auth = Buffer.concat([sha(Buffer.from(trust.rpId)), Buffer.from([0x05]), Buffer.alloc(4)]);
    const cd = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: claimCommitment, origin: trust.webOrigin }));
    const sig = nodeSign("sha256", Buffer.concat([auth, sha(cd)]), k.privateKey);
    const assertionCommitment = b64u(sha(Buffer.from("b-origin/assertion/v1\0"), lp(salt), lp(auth), lp(cd), lp(sig), lp(k.cose)));
    return { body: { claim, claimCommitment, assertionCommitment }, opening: { salt: b64u(salt), nonce: b64u(nonce), authenticatorData: b64u(auth), clientDataJSON: b64u(cd), signature: b64u(sig), credentialPublicKey: b64u(k.cose) } };
}
const pressOf = (statement, i, k, over = {}) => press({ ...partyClaim(partyDigest(statement, i)), ...over }, k);

const STMT = ["b-agreement/v1", "title: A photograph for a menu", "party: @ana Ana Example", "party: @ben Ben Example", "open-until: 2027-01-15T12:00Z", "language: en",
    "salt: 00112233445566778899aabbccddeeff", "", "party 1 gives, en (1 line):", "A photograph.", "", "party 2 gives, en (1 line):", "USD 120.", "", "terms, en (0 lines):"].join("\n") + "\n";
const STMT_BIZ = STMT.replace("party: @ben Ben Example", "party: #examplecafe Example Cafe Co., Ltd.\nsigner: @ben Ben Example\nrole: owner");
const STMT_SAME = STMT_BIZ.replace("party: @ana Ana Example", "party: @ben Ben Example");   // @ben on one side, and for #examplecafe on the other

const T1 = "2026-12-03T10:00Z", T2 = "2026-12-04T09:00Z";
const record = (p, witnessedAt, over = {}) => ({ t: "record", v: 2, ...p.body, ownerTag: "t", handlePointer: "h", poh: ["passkey"], witnessedAt, kid: KID, ...over });
const filler = (at = "2026-12-01T00:00Z") => record(press({ ...partyClaim("00".repeat(32)), tool: "sign.333.eco", mime: "image/png", bytes: 5 }, EVE), at);
const withdraw = (target, at, over = {}) => ({ t: "withdraw", v: 1, target, claimCommitment: "c", assertionCommitment: "a", witnessedAt: at, kid: KID, ...over });
/** The log as its tiles serve it: entry n is at index n, canonical, witness-signed (unless `unsigned`). */
function logOf(items) {
    const entries = items.map((e, index) => (e._raw ? e._raw : signed({ ...e, index })));
    const bundle = Buffer.concat(entries.map((e) => { const b = Buffer.from(canonical(e)); const l = Buffer.alloc(2); l.writeUInt16BE(b.length); return Buffer.concat([l, b]); }));
    return { entries, size: entries.length, get: async (path) => (path === `tile/entries/000.p/${entries.length}` ? new Uint8Array(bundle) : null) };
}
const listing = (k, over = {}) => ({ key: keyOf(k), record: 1, since: "2026-11-01T00:00Z", until: null, ...over });
const registry = (map) => async (name) => { if (!(name in map)) throw new Error("registry down"); const v = map[name]; return Array.isArray(v) ? { name, keys: v } : v; };
const proof = (index, p) => ({ kind: "b-origin-proof", version: 1, index, opening: p.opening });

/** The default world: record 1 is Ana's press of d_1 at T1, record 2 is Ben's press of d_2 at T2; both names list their keys. */
function world(o = {}) {
    const stmt = o.stmt ?? STMT, a = pressOf(stmt, 1, o.k1 ?? ANA, o.over1), b = pressOf(stmt, 2, o.k2 ?? BEN, o.over2);
    const items = o.items ? o.items(a, b) : [filler(), record(a, o.t1 ?? T1), record(b, o.t2 ?? T2)];
    const log = logOf(items);
    const calls = [];
    const lk = o.lookup ?? registry(o.reg ?? { "@ana": [listing(ANA)], "@ben": [listing(BEN)], ...(o.moreReg ?? {}) });
    return { stmt, a, b, log, calls, run: (extra = {}) => checkAgreement({ statement: stmt, proofs: o.proofs ? o.proofs(a, b) : [proof(1, a), proof(2, b)], ...extra }, { trust: TRUST, get: log.get, size: log.size, lookup: async (n) => { calls.push(n); return lk(n); }, ...(o.deps ?? {}) }) };
}
const BANNED = /valid|binding|verified|kept|broken/i;
const seen = [];
const go = async (o, extra) => { const r = await world(o).run(extra); seen.push(r); return r; };

test("CONTROL (the default world): both pressed, both names confirmed, the acceptance in time, no withdrawal before it", async () => {
    const r = await go();
    assert.equal(r.finding, "both-pressed"); assert.deepEqual(r.findings, ["both-pressed"]);
    assert.deepEqual(r.parties.map((p) => [p.i, p.record, p.confirmed, p.why, p.name]), [[1, 1, true, null, "@ana"], [2, 2, true, null, "@ben"]]);
    assert.deepEqual(r.offer, { party: 1, record: 1 }); assert.deepEqual(r.acceptance, { party: 2, record: 2, inTime: true }); assert.equal(r.withdrawal, null);
    assert.equal(r.parties[0].key, keyOf(ANA)); assert.equal(r.sha256, hexOf(STMT));
    assert.deepEqual(r.notChecked.map((n) => n.item), ["waiting-list"], "no waiting reader given is said, not hidden");
});

// ── §9.6 step 1: unreadable ──────────────────────────────────────────────────────────────────────────────────────────────
test("step 1: a statement this checker cannot read is `unreadable`, and the log is not even asked; CONTROL: the same text, readable, is read", async () => {
    const asked = [];
    const deps = { trust: TRUST, get: async (p) => { asked.push(p); return null; }, size: 3, lookup: async () => { throw new Error("no"); } };
    for (const bad of [STMT + "\n", STMT.replace("open-until: 2027-01-15T12:00Z\n", ""), "", "hello\n", noticeOf("a".repeat(64), 1, [], ["notice (1 line):", "x"]), endOf("a".repeat(64))]) {
        const r = await checkAgreement({ statement: bad, proofs: [] }, deps);
        assert.equal(r.finding, "unreadable"); assert.equal(typeof r.why, "string");
    }
    assert.deepEqual(asked, []);
    assert.equal((await checkAgreement({ statement: STMT, proofs: [] }, deps)).finding, "unavailable", "readable: it went to the log (which was down)");
});

// ── step 2: the presses ──────────────────────────────────────────────────────────────────────────────────────────────────
test("step 2: a record of d_i with another tool, an extra field, other bytes, another mime, not declared, another source is IGNORED (a missing press); CONTROL: the exact claim counts", async () => {
    const variants = [{ tool: "sign.333.eco" }, { tool: "agreement.333.example" }, { pixels: "ab" }, { bytes: 58 }, { mime: "image/png" }, { declared: false }, { source: "camera" }, { v: 1 }];
    for (const over of variants) {
        const r = await go({ over2: over });
        assert.equal(r.finding, "offer-only", JSON.stringify(over));
        assert.equal(r.parties[1].record, null); assert.equal(r.parties[1].why, "no-press");
    }
    const r = await go({ over2: {} });
    assert.equal(r.finding, "both-pressed");
});
test("step 2: a record whose witness signature is another key's, or whose body was changed, is ignored; CONTROL: the log's own signature counts", async () => {
    const other = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
    const forged = await go({ items: (a, b) => [filler(), record(a, T1), { _raw: signed({ ...record(b, T2), index: 2 }, other) }] });
    assert.equal(forged.finding, "offer-only");
    const edited = await go({ items: (a, b) => [filler(), record(a, T1), { _raw: { ...signed({ ...record(b, T2), index: 2 }), witnessedAt: "2026-12-04T09:01Z" } }] });
    assert.equal(edited.finding, "offer-only");
    const unknownKid = await go({ items: (a, b) => [filler(), record(a, T1), record(b, T2, { kid: "nobody" })] });
    assert.equal(unknownKid.finding, "offer-only");
    assert.equal((await go()).finding, "both-pressed");
});
test("step 2: the waiting list: a press only there counts (it carries the log's signature); no reader, no such press; a bad signature there does not", async () => {
    const o = { items: (a, b) => [filler(), record(a, T1)] };
    const w = world(o), bPress = signed({ ...record(w.b, T2), index: 2 });
    const withWaiting = await w.run(); assert.equal(withWaiting.finding, "offer-only", "no reader: only the log is read, and that is said");
    assert.ok(withWaiting.notChecked.some((n) => n.item === "waiting-list"));
    const ok = await checkAgreement({ statement: w.stmt, proofs: [proof(1, w.a), proof(2, w.b)] }, { trust: TRUST, get: w.log.get, size: w.log.size, waiting: async () => [bPress], lookup: registry({ "@ana": [listing(ANA)], "@ben": [listing(BEN)] }) });
    assert.equal(ok.finding, "both-pressed"); assert.equal(ok.parties[1].record, 2); assert.ok(!ok.notChecked.some((n) => n.item === "waiting-list"));
    const bad = await checkAgreement({ statement: w.stmt, proofs: [proof(1, w.a), proof(2, w.b)] }, { trust: TRUST, get: w.log.get, size: w.log.size, waiting: async () => [{ ...bPress, witnessedAt: "2026-12-04T09:01Z" }], lookup: registry({ "@ana": [listing(ANA)], "@ben": [listing(BEN)] }) });
    assert.equal(bad.finding, "offer-only");
});
test("step 2: several records of one d_i (anyone holding the text can press it): the record a proof names decides; with no proof, the earliest, unopened; the others are counted", async () => {
    const o = { items: (a, b) => [filler(), record(a, T1), record(pressOf(STMT, 2, EVE), "2026-12-03T11:00Z"), record(b, T2)] };
    const named = await go({ ...o, proofs: (a, b) => [proof(1, a), proof(3, b)] });
    assert.equal(named.parties[1].record, 3); assert.equal(named.parties[1].otherRecords, 1); assert.equal(named.finding, "both-pressed");
    const unnamed = await go({ ...o, proofs: (a) => [proof(1, a)] });
    assert.equal(unnamed.parties[1].record, 2, "the earliest, which has no proof"); assert.equal(unnamed.parties[1].why, "no-proof"); assert.equal(unnamed.finding, "not-confirmed");
});

// ── step 3: openings ─────────────────────────────────────────────────────────────────────────────────────────────────────
test("step 3: no proof, a proof whose opening is another press's, a proof for a record that is not this party's: not confirmed, with the reason; CONTROL: the right proof confirms", async () => {
    const noProof = await go({ proofs: (a) => [proof(1, a)] });
    assert.equal(noProof.finding, "not-confirmed"); assert.deepEqual(noProof.parties.map((p) => p.why), [null, "no-proof"]);
    const swapped = await go({ proofs: (a, b) => [proof(1, a), proof(2, a)] });
    assert.deepEqual(swapped.parties.map((p) => p.why), [null, "opening-failed"]); assert.equal(swapped.finding, "not-confirmed");
    const elsewhere = await go({ proofs: (a, b) => [proof(1, a), proof(0, b)] });
    assert.equal(elsewhere.parties[1].why, "no-proof", "a proof for the filler record is not Ben's press");
    const shape = await go({ proofs: (a, b) => [proof(1, a), { ...proof(2, b), kind: "b-mail-proof" }] });
    assert.equal(shape.parties[1].why, "no-proof", "not a proof");
    assert.equal((await go()).finding, "both-pressed");
});

// ── step 4: two signers ──────────────────────────────────────────────────────────────────────────────────────────────────
test("step 4: the same passkey pressed both sides: `one-signer`; CONTROL: two passkeys", async () => {
    const r = await go({ k2: ANA, reg: { "@ana": [listing(ANA)], "@ben": [listing(ANA)] } });
    assert.equal(r.finding, "one-signer");
    const alone = await go({ k1: EVE, k2: EVE, reg: { "@ana": [], "@ben": [] } });
    assert.ok(alone.findings.includes("one-signer"), "the same key is enough, whatever the registry lists");
    assert.equal((await go()).finding, "both-pressed");
});
test("step 4: a key listed for the OTHER party's name: `one-signer`; CONTROL: not listed there", async () => {
    const r = await go({ reg: { "@ana": [listing(ANA)], "@ben": [listing(BEN), listing(ANA)] } });
    assert.equal(r.finding, "one-signer");
    const r2 = await go({ reg: { "@ana": [listing(ANA), listing(BEN)], "@ben": [listing(BEN)] } });
    assert.equal(r2.finding, "one-signer", "and the other way round");
    assert.equal((await go({ reg: { "@ana": [listing(ANA)], "@ben": [listing(BEN), listing(EVE)] } })).finding, "both-pressed", "another key listed there is nothing");
});
test("step 4: one name on both sides (a person, and a business signed for by that same person): `one-signer`, though the parser takes the text; CONTROL: a different signer", async () => {
    assert.doesNotThrow(() => parseAgreement(STMT_SAME));
    const r = await go({ stmt: STMT_SAME, reg: { "@ben": [listing(BEN), listing(ANA)] } });
    assert.equal(r.finding, "one-signer");
    const nameOnly = await go({ stmt: STMT_SAME, reg: { "@ben": [] } });
    assert.ok(nameOnly.findings.includes("one-signer"), "two keys, one name: the name is enough");
    const c = await go({ stmt: STMT_BIZ });
    assert.ok(!c.findings.includes("one-signer"));
});

// ── step 5: names, as of the press ───────────────────────────────────────────────────────────────────────────────────────
test("step 5: a key not listed for its party: `not-confirmed`, and which party and why; CONTROL: listed", async () => {
    const r = await go({ reg: { "@ana": [listing(ANA)], "@ben": [listing(EVE)] } });
    assert.equal(r.finding, "not-confirmed"); assert.deepEqual(r.parties.map((p) => [p.confirmed, p.why]), [[true, null], [false, "key-not-listed"]]);
    const none = await go({ reg: { "@ana": [], "@ben": [listing(BEN)] } });
    assert.deepEqual(none.parties.map((p) => p.why), ["key-not-listed", null]);
});
test("step 5: a removed key (`until` before the press): not confirmed; at the press's own minute too (before any until); CONTROL: until after the press", async () => {
    const r = await go({ reg: { "@ana": [listing(ANA, { until: "2026-12-03T09:59Z" })], "@ben": [listing(BEN)] } });
    assert.equal(r.finding, "not-confirmed"); assert.equal(r.parties[0].why, "removed-before");
    assert.equal((await go({ reg: { "@ana": [listing(ANA, { until: T1 })], "@ben": [listing(BEN)] } })).parties[0].why, "removed-before");
    assert.equal((await go({ reg: { "@ana": [listing(ANA, { until: "2026-12-03T10:01Z" })], "@ben": [listing(BEN)] } })).finding, "both-pressed");
});
test("step 5: a press BEFORE the key's `since`: not confirmed; at `since` itself: confirmed (at or after)", async () => {
    const r = await go({ reg: { "@ana": [listing(ANA, { since: "2026-12-03T10:01Z" })], "@ben": [listing(BEN)] } });
    assert.equal(r.parties[0].why, "before-listing"); assert.equal(r.finding, "not-confirmed");
    assert.equal((await go({ reg: { "@ana": [listing(ANA, { since: T1 })], "@ben": [listing(BEN)] } })).finding, "both-pressed");
});
test("step 5: times are compared AS TIMES: an `until` with seconds and milliseconds after a minute-precision press stands (text order says otherwise); a `since` likewise", async () => {
    assert.ok("2026-12-03T10:00Z" > "2026-12-03T10:00:30.000Z", "the trap: as text the press comes after the removal");
    assert.equal((await go({ reg: { "@ana": [listing(ANA, { until: "2026-12-03T10:00:30.000Z" })], "@ben": [listing(BEN)] } })).finding, "both-pressed");
    assert.equal((await go({ reg: { "@ana": [listing(ANA, { since: "2026-12-03T09:59:59.999Z" })], "@ben": [listing(BEN)] } })).finding, "both-pressed");
    assert.equal((await go({ reg: { "@ana": [listing(ANA, { since: "2026-12-03T10:00:00.001Z" })], "@ben": [listing(BEN)] } })).parties[0].why, "before-listing");
});
test("step 5: a time that is not a time (NaN) is never read as fine: not confirmed", async () => {
    for (const over of [{ since: "yesterday" }, { until: "soon" }, { since: undefined }, { until: undefined }, { since: "2026-02-30T00:00Z" }]) {
        const r = await go({ reg: { "@ana": [listing(ANA, over)], "@ben": [listing(BEN)] } });
        assert.equal(r.finding, "not-confirmed", JSON.stringify(over)); assert.equal(r.parties[0].why, "bad-time");
    }
});
test("step 5: a key listed twice (removed, then shown again): confirmed by the listing that held at the press", async () => {
    const reg = { "@ana": [listing(ANA, { until: "2026-12-01T00:00Z" }), listing(ANA, { since: "2026-12-02T00:00Z" })], "@ben": [listing(BEN)] };
    assert.equal((await go({ reg })).finding, "both-pressed");
});
test("step 5: an address: the answer's name must be that address (§9.4); an address sending visitors to an @name answers that page: not confirmed; CONTROL: the address's own answer", async () => {
    const ADDR = "B:7K3M-9XD2-QH4N", stmt = STMT.replace("party: @ana Ana Example", `party: ${ADDR} Ana Example`);
    const redirected = await go({ stmt, reg: { [ADDR]: { name: "@ana", keys: [listing(ANA)] }, "@ben": [listing(BEN)] } });
    assert.equal(redirected.finding, "not-confirmed"); assert.equal(redirected.parties[0].why, "name-differs");
    const own = await go({ stmt, reg: { [ADDR]: { name: ADDR, keys: [{ ...listing(ANA), salt: "s" }] }, "@ben": [listing(BEN)] } });
    assert.equal(own.finding, "both-pressed");
});
test("step 5: a business: the key is looked up under the SIGNER's @name; the signer list is `not checked until that list is defined`; CONTROL: a person's party has no such entry", async () => {
    const r = await go({ stmt: STMT_BIZ });
    assert.equal(r.finding, "both-pressed");
    const nc = r.notChecked.find((n) => n.item === "signer-list");
    assert.deepEqual([nc.party, nc.tag, nc.signer], [2, "#examplecafe", "@ben"]);
    assert.ok(!(await go()).notChecked.some((n) => n.item === "signer-list"));
    const w = world({ stmt: STMT_BIZ }); await w.run(); assert.ok(!w.calls.includes("#examplecafe") && w.calls.includes("@ben"));
});

// ── step 6: order by log index; the acceptance in time ───────────────────────────────────────────────────────────────────
test("step 6: the offer is the press with the lower LOG INDEX, never the earlier minute", async () => {
    const r = await go({ items: (a, b) => [filler(), record(b, "2026-12-03T10:05Z"), record(a, "2026-12-03T10:00Z")] });
    assert.deepEqual(r.offer, { party: 2, record: 1 }); assert.deepEqual(r.acceptance, { party: 1, record: 2, inTime: true });
    // the log's entries are not in index order in the list a waiting reader returns: still by index
    const w = world({ items: (a, b) => [filler(), record(a, T1)] });
    const late = signed({ ...record(w.b, T2), index: 5 }), early = signed({ ...record(pressOf(STMT, 2, EVE), T2), index: 3 });
    const r2 = await checkAgreement({ statement: w.stmt, proofs: [proof(1, w.a), proof(5, w.b)] }, { trust: TRUST, get: w.log.get, size: w.log.size, waiting: async () => [late, early], lookup: registry({ "@ana": [listing(ANA)], "@ben": [listing(BEN)] }) });
    assert.equal(r2.parties[1].record, 5, "the proof names it");
});
test("step 6: the acceptance after `open-until`: `lapsed`, and still the facts; at the last minute: in time; CONTROL", async () => {
    const r = await go({ t2: "2027-01-15T12:01Z" });
    assert.equal(r.finding, "lapsed"); assert.equal(r.acceptance.inTime, false); assert.deepEqual(r.parties.map((p) => p.confirmed), [true, true]);
    assert.equal((await go({ t2: "2027-01-15T12:00Z" })).finding, "both-pressed");
});
test("step 6: `open-until` is compared AS TIMES: a record 30 seconds after the last minute is late though its text sorts earlier; CONTROL: the same minute", async () => {
    assert.ok("2027-01-15T12:00:30Z" < "2027-01-15T12:00Z", "the trap: as text it sorts before");
    assert.equal((await go({ t2: "2027-01-15T12:00:30Z" })).finding, "lapsed");
});
test("step 6: the first press after the close alone is an offer that was never accepted; the offer's own time is not tested against `open-until`", async () => {
    const r = await go({ items: (a) => [filler(), record(a, "2027-02-01T00:00Z")] });
    assert.equal(r.finding, "offer-only");
});
test("step 6: a record whose time cannot be read is `unreadable`, never in time", async () => {
    const r = await go({ t2: "tomorrow" });
    assert.equal(r.finding, "unreadable"); assert.equal(r.why, "record-time");
});

// ── withdrawals ──────────────────────────────────────────────────────────────────────────────────────────────────────────
test("the offer withdrawn before the second press: `withdrawn-before-second`, with the withdrawal's record; CONTROL: no withdrawal", async () => {
    const r = await go({ items: (a, b) => [filler(), record(a, T1), withdraw(1, "2026-12-03T12:00Z"), record(b, T2)] });
    assert.equal(r.finding, "withdrawn-before-second"); assert.deepEqual(r.withdrawal, { record: 2, target: 1 }); assert.equal(r.parties[1].record, 3);
    assert.ok(!r.also.some((x) => x.finding === "withdrawal-after-both"), "a withdrawal before the second press is not reported as after it");
    assert.equal((await go()).finding, "both-pressed");
});
test("a withdrawal AFTER both pressed: the agreement stands, reported beside, never `withdrawn`; CONTROL: the same withdrawal one place earlier IS before", async () => {
    const r = await go({ items: (a, b) => [filler(), record(a, T1), record(b, T2), withdraw(1, "2026-12-05T12:00Z")] });
    assert.equal(r.finding, "both-pressed"); assert.ok(!r.findings.includes("withdrawn-before-second"));
    assert.deepEqual(r.also.filter((x) => x.finding === "withdrawal-after-both"), [{ finding: "withdrawal-after-both", record: 3, target: 1, recordStands: true }]);
    const acc = await go({ items: (a, b) => [filler(), record(a, T1), record(b, T2), withdraw(2, "2026-12-05T12:00Z")] });
    assert.equal(acc.finding, "both-pressed"); assert.equal(acc.also[0].target, 2);
    assert.equal((await go({ items: (a, b) => [filler(), record(a, T1), withdraw(1, "2026-12-05T12:00Z"), record(b, T2)] })).finding, "withdrawn-before-second");
});
test("withdrawals are ordered by LOG INDEX, never by the minute they carry: a withdrawal indexed after the second press with an earlier minute is after", async () => {
    const r = await go({ items: (a, b) => [filler(), record(a, T1), record(b, T2), withdraw(1, "2026-12-03T10:30Z")] });
    assert.equal(r.finding, "both-pressed"); assert.equal(r.also[0].finding, "withdrawal-after-both");
});
test("a withdrawal the log's key did not sign, or of another record, is nothing; a withdrawal of the offer with no second press: the offer, withdrawn", async () => {
    const other = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
    const forged = await go({ items: (a, b) => [filler(), record(a, T1), { _raw: signed({ ...withdraw(1, "2026-12-03T12:00Z"), index: 2 }, other) }, record(b, T2)], proofs: (a, b) => [proof(1, a), proof(3, b)] });
    assert.equal(forged.finding, "both-pressed");
    const elsewhere = await go({ items: (a, b) => [filler(), record(a, T1), withdraw(0, "2026-12-03T12:00Z"), record(b, T2)], proofs: (a, b) => [proof(1, a), proof(3, b)] });
    assert.equal(elsewhere.finding, "both-pressed");
    const alone = await go({ items: (a) => [filler(), record(a, T1), withdraw(1, "2026-12-03T12:00Z")] });
    assert.equal(alone.finding, "withdrawn-before-second"); assert.equal(alone.acceptance, null);
});

// ── one press ────────────────────────────────────────────────────────────────────────────────────────────────────────────
test("only one press: `offer-only`, from whom (record n), the other party not pressed; either party may be the one; no press at all: `no-press` (the table has no row)", async () => {
    const r = await go({ items: (a) => [filler(), record(a, T1)] });
    assert.equal(r.finding, "offer-only"); assert.deepEqual(r.offer, { party: 1, record: 1 }); assert.equal(r.acceptance, null); assert.equal(r.parties[1].record, null);
    const b = await go({ items: (a, b2) => [filler(), record(b2, T2)] });
    assert.deepEqual(b.offer, { party: 2, record: 1 });
    assert.equal((await go({ items: () => [filler()] })).finding, "no-press");
});

// ── afterwards: ends, notices ────────────────────────────────────────────────────────────────────────────────────────────
const endPresses = (end, i) => pressOf(end, i, i === 1 ? ANA : BEN);
test("both pressed an end after the agreement: `both-ended` (records e, f), beside the agreement; CONTROL: one party alone is not both; an end pressed BEFORE the second press is not afterwards", async () => {
    const end = endOf(hexOf(STMT));
    const both = await go({ items: (a, b) => [filler(), record(a, T1), record(b, T2), record(endPresses(end, 1), "2027-01-01T00:00Z"), record(endPresses(end, 2), "2027-01-02T00:00Z")] }, { ends: [end] });
    assert.equal(both.finding, "both-pressed"); assert.deepEqual(both.also.find((x) => x.finding === "both-ended"), { finding: "both-ended", records: [3, 4] });
    assert.ok(both.notChecked.some((n) => n.item === "end-press-keys"));
    const one = await go({ items: (a, b) => [filler(), record(a, T1), record(b, T2), record(endPresses(end, 1), "2027-01-01T00:00Z")] }, { ends: [end] });
    assert.deepEqual(one.also.find((x) => x.finding === "end-one-party"), { finding: "end-one-party", party: 1, record: 3 }); assert.ok(!one.also.some((x) => x.finding === "both-ended"));
    const early = await go({ items: (a, b) => [filler(), record(a, T1), record(endPresses(end, 1), "2026-12-03T10:10Z"), record(endPresses(end, 2), "2026-12-03T10:11Z"), record(b, T2)] }, { ends: [end] });
    assert.ok(!early.also.some((x) => x.finding === "both-ended")); assert.equal(early.ignored[0].why, "no press after the second press");
    const other = await go({ items: (a, b) => [filler(), record(a, T1), record(b, T2), record(endPresses(endOf("f".repeat(64)), 1), "2027-01-01T00:00Z"), record(endPresses(endOf("f".repeat(64)), 2), "2027-01-02T00:00Z")] }, { ends: [endOf("f".repeat(64))] });
    assert.ok(!other.also.some((x) => x.finding === "both-ended")); assert.equal(other.ignored[0].item, "end", "an end of another agreement");
});
test("a notice after both pressed: `notice` from its party (record k), with what it disowns, beside the agreement; CONTROL: the same notice pressed with the OTHER party's fingerprint is not a notice from that party", async () => {
    const note = noticeOf(hexOf(STMT), 2, ["disowns: 1"], ["notice (1 line):", "The delivery came on 3 March."]);
    const r = await go({ items: (a, b) => [filler(), record(a, T1), record(b, T2), record(pressOf(note, 2, BEN), "2027-03-03T00:00Z")] }, { notices: [note] });
    assert.equal(r.finding, "both-pressed"); assert.deepEqual(r.also.find((x) => x.finding === "notice"), { finding: "notice", from: 2, record: 3, disowns: 1 });
    const wrong = await go({ items: (a, b) => [filler(), record(a, T1), record(b, T2), record(pressOf(note, 1, ANA), "2027-03-03T00:00Z")] }, { notices: [note] });
    assert.ok(!wrong.also.some((x) => x.finding === "notice"));
    const notNotice = await go({}, { notices: [endOf(hexOf(STMT))] }); assert.equal(notNotice.ignored[0].item, "notice");
});

// ── amendments ───────────────────────────────────────────────────────────────────────────────────────────────────────────
test("an amendment chain, earliest first, each checked as above; its earlier text not given: not checked; CONTROL: no `amends`, no chain", async () => {
    const v1 = STMT, v2 = STMT.replace("USD 120.", "USD 130.").replace("salt:", `amends: ${hexOf(v1)}\nsalt:`), v3 = STMT.replace("USD 120.", "USD 140.").replace("salt:", `amends: ${hexOf(v2)}\nsalt:`);
    const a1 = pressOf(v1, 1, ANA), b1 = pressOf(v1, 2, BEN), a2 = pressOf(v2, 1, ANA), b2 = pressOf(v2, 2, BEN), a3 = pressOf(v3, 1, ANA), b3 = pressOf(v3, 2, BEN);
    const log = logOf([filler(), record(a1, T1), record(b1, T1), record(a2, T2), record(b2, T2), record(a3, "2026-12-10T00:00Z")]);
    const deps = { trust: TRUST, get: log.get, size: log.size, lookup: registry({ "@ana": [listing(ANA)], "@ben": [listing(BEN)] }) };
    const proofs = [proof(1, a1), proof(2, b1), proof(3, a2), proof(4, b2), proof(5, a3)];
    const r = await checkAgreement({ statement: v3, proofs, earlier: [v1, v2] }, deps);
    assert.equal(r.finding, "offer-only", "the amendment itself: pressed by one party so far");
    const chain = r.also.find((x) => x.finding === "amendment-chain");
    assert.deepEqual(chain.chain.map((c) => [c.sha256, c.finding, c.sameParties]), [[hexOf(v1), "both-pressed", true], [hexOf(v2), "both-pressed", true]]); assert.equal(chain.complete, true);
    const missing = await checkAgreement({ statement: v3, proofs, earlier: [v2] }, deps);
    assert.deepEqual(missing.notChecked.filter((n) => n.item === "amendment").map((n) => n.amends), [hexOf(v1)]);
    assert.equal(missing.also.find((x) => x.finding === "amendment-chain").complete, false);
    const none = await checkAgreement({ statement: v3, proofs, earlier: [] }, deps);
    assert.equal(none.also.length, 0); assert.deepEqual(none.notChecked.filter((n) => n.item === "amendment").map((n) => n.amends), [hexOf(v2)]);
    const plain = await checkAgreement({ statement: v1, proofs }, deps); assert.equal(plain.also.length, 0);
    const swapped = v2.replace("party: @ana Ana Example\nparty: @ben Ben Example", "party: @ben Ben Example\nparty: @ana Ana Example");
    const wrongOrder = await checkAgreement({ statement: swapped, proofs: [], earlier: [v1] }, deps);
    assert.equal(wrongOrder.also[0].chain[0].sameParties, false);
});

// ── unavailable: never read as fine ──────────────────────────────────────────────────────────────────────────────────────
test("unavailable: the log cannot be read (a tile missing, a thrown read, junk): `unavailable`, never offer-only or fine; CONTROL: the same world reads", async () => {
    const w = world();
    for (const get of [async () => null, async () => { throw new Error("offline"); }, async () => new Uint8Array([0, 5, 1, 2, 3])]) {
        const r = await checkAgreement({ statement: w.stmt, proofs: [] }, { trust: TRUST, get, size: w.log.size, lookup: registry({}) });
        assert.equal(r.finding, "unavailable"); assert.equal(r.why, "log"); assert.deepEqual(r.findings, ["unavailable"]);
    }
    assert.equal((await go()).finding, "both-pressed");
});
test("unavailable: the registry cannot be reached while both pressed (or one): `unavailable`, and no party reads confirmed; CONTROL: it answers", async () => {
    const down = async () => { throw new Error("registry down"); };
    for (const o of [{}, { items: (a) => [filler(), record(a, T1)] }]) {
        const r = await go({ ...o, lookup: down });
        assert.equal(r.finding, "unavailable"); assert.equal(r.why, "registry"); assert.deepEqual(r.parties, []);
    }
    const half = await go({ lookup: async (n) => { if (n === "@ben") throw new Error("down"); return { name: n, keys: [listing(ANA)] }; } });
    assert.equal(half.finding, "unavailable", "one name unreachable is enough");
});
test("unavailable: a waiting list that was given but cannot be read; CONTROL: given and readable", async () => {
    const w = world(), deps = { trust: TRUST, get: w.log.get, size: w.log.size, lookup: registry({ "@ana": [listing(ANA)], "@ben": [listing(BEN)] }) };
    for (const waiting of [async () => { throw new Error("down"); }, async () => null]) assert.equal((await checkAgreement({ statement: w.stmt, proofs: [] }, { ...deps, waiting })).why, "waiting");
    assert.equal((await checkAgreement({ statement: w.stmt, proofs: [proof(1, w.a), proof(2, w.b)] }, { ...deps, waiting: async () => [] })).finding, "both-pressed");
});

// ── the words ────────────────────────────────────────────────────────────────────────────────────────────────────────────
test("⛔ no report holds *valid*, *binding*, *verified*, *kept* or *broken* (§9.6): every report the suite made, as JSON; CONTROL: the matcher sees them", async () => {
    await go({ k2: ANA, reg: { "@ana": [listing(ANA)], "@ben": [listing(ANA)] } });
    await go({ proofs: (a, b) => [proof(1, a), proof(2, a)] });
    await go({ t2: "2027-01-15T12:01Z" });
    await checkAgreement({ statement: "nonsense", proofs: [] }, {});
    assert.ok(seen.length > 20, `${seen.length} reports`);
    for (const r of seen) assert.doesNotMatch(JSON.stringify(r), BANNED);
    assert.match("not verified", BANNED); assert.match("is valid", BANNED);
});
