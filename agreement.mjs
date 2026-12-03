// @333eco/origin-verify/agreement. CC0. Checks a `b-agreement/v1` statement against the public log, by b-poh-statements v1.12 §3.4 (the text)
// and §9.6 (the steps and the report). No runtime dependencies; browser or Node: only primitives.mjs and index.mjs are imported.
// ⛔ It reports facts, each scoped, as CODES for a page to put words on. It never says "valid", "binding", "verified", "kept" or "broken" (§9.6).
// "A reading" in a comment marks a place where the public text is silent or ambiguous and the most conservative reading was taken.
import { concat, hex, sha256, text, u32, utf8 } from "./primitives.mjs";
import { canonical, checkReveal, checkWitnessSignature, readEntries } from "./index.mjs";

export const KINDS = ["b-agreement/v1", "b-agreement-end/v1", "b-agreement-notice/v1"];
const DOMAIN = utf8("b-agreement/v1/party\0");
const MATCH = utf8("b-agreement/v1/match\0");

// ── §3.4.2: the per-party press ─────────────────────────────────────────────────────────────────────────────────────────
/** The 57 bytes party i (1 or 2) presses over, for every statement of the family (an agreement, an end, a notice). */
export function partyPreimage(statement, i) {
  if (i !== 1 && i !== 2) throw new Error("party is 1 or 2");
  return concat(DOMAIN, u32(i), sha256(utf8(statement)));
}
/** d_i, in hex. */
export const partyDigest = (statement, i) => hex(sha256(partyPreimage(statement, i)));
/** The claim every press of the family carries: fixed in every field but the fingerprint. */
export const partyClaim = (d) => ({ v: 2, sha256: d, mime: "application/octet-stream", bytes: 57, source: "digitalCreation", tool: "agreement.333.eco", declared: true });

// ── the match code ───────────────────────────────────────────────────────────────────────────────────────────────────────
/** Twelve decimal digits: the first 8 bytes of sha256("b-agreement/v1/match\0" || sha256(statement)), big-endian, mod 10^12. It catches a mix-up, never a determined drafter. */
export function matchCode(statement) {
  const m = sha256(MATCH, sha256(utf8(statement)));
  return String(new DataView(m.buffer, m.byteOffset, 8).getBigUint64(0, false) % 1000000000000n).padStart(12, "0");
}
/** Four groups of three, single spaces; for lang "km" in Khmer numerals (U+17E0 to U+17E9): the same number. */
export function matchShown(code, lang) {
  if (!/^\d{12}$/.test(String(code))) throw new Error("a match code is 12 digits");
  const g = String(code).match(/\d{3}/g).join(" ");
  return lang === "km" ? g.replace(/\d/g, (x) => String.fromCharCode(0x17e0 + Number(x))) : g;
}

// ── §3.4: the text ───────────────────────────────────────────────────────────────────────────────────────────────────────
// Characters: NFC, no control character but LF, no tab, no space but U+0020, no soft hyphen, no direction control, no byte-order mark, no line or
// paragraph separator, no line ending in whitespace or a zero-width character. Khmer's U+200B to U+200D stay allowed inside a line.
const FORBIDDEN = /[\u0000-\u0009\u000B-\u001F\u007F-\u009F\u00A0\u00AD\u061C\u1680\u2000-\u200A\u200E\u200F\u2028\u2029\u202A-\u202F\u205F\u2066-\u2069\u3000\uFEFF]/u;
const TRAILING = /[\s\u200B-\u200D]$/u;
// A reading: the spec says "folded name or tag: lowercase letters and digits only" and sets no length; 64 is what the two existing ports use.
const NAME = "@[a-z0-9]{1,64}";
const ADDRESS = "B:[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}";
const TAG = "#[a-z0-9]{1,64}";
const HEX64 = /^[0-9a-f]{64}$/, SALT = /^[0-9a-f]{32}$/, MINUTE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})Z$/;
// A reading: "<language tag>" is not defined further; the two existing ports accept a lowercase 2-3 letter primary tag and subtags of 2-8 letters or digits.
const LANG = /^[a-z]{2,3}(-[A-Za-z0-9]{2,8})*$/;
const oneLine = (v, max, what) => {
  if (!v || v.length > max || /^\s|\s$/u.test(v) || /\s{2}/u.test(v)) throw new Error(`${what}: one line, no leading, trailing or doubled spaces, at most ${max} characters`);
  return v;
};

const daysIn = (y, m) => (m === 2 ? (y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0) ? 29 : 28) : [4, 6, 9, 11].includes(m) ? 30 : 31);
/** A UTC time in ms from `YYYY-MM-DDTHH:MM[:SS[.fff]]Z`, or NaN. Explicit range checks, so engines cannot disagree over 02-30 or 24:00. Compare the numbers, never the text. */
export function timeOf(s) {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(\.\d+)?)?Z$/.exec(typeof s === "string" ? s : "");
  if (!m) return NaN;
  const [y, mo, d, h, mi, sec] = [m[1], m[2], m[3], m[4], m[5], m[6] ?? "0"].map(Number);
  if (mo < 1 || mo > 12 || d < 1 || d > daysIn(y, mo) || h > 23 || mi > 59 || sec > 59) return NaN;
  return Date.UTC(y, mo - 1, d, h, mi, sec) + (m[7] ? Math.round(Number(m[7]) * 1000) : 0);
}

function linesOf(statement) {
  if (typeof statement !== "string" || !statement.endsWith("\n") || statement.endsWith("\n\n")) throw new Error("ends with exactly one newline");
  if (statement.normalize("NFC") !== statement) throw new Error("not NFC");
  if (FORBIDDEN.test(statement)) throw new Error("a forbidden character");
  // A reading: a lone surrogate cannot come from UTF-8 and would be hashed as U+FFFD, so the words shown would not be the bytes pressed.
  if (new TextDecoder("utf-8", { ignoreBOM: true }).decode(utf8(statement)) !== statement) throw new Error("not well-formed text");
  const ls = statement.slice(0, -1).split("\n");
  ls.forEach((l, n) => { if (TRAILING.test(l)) throw new Error(`line ${n + 1} ends in whitespace`); });
  return ls;
}
// Blocks: `<head> (<n> line|lines):`, then exactly n lines as they are. The count, not the content, ends a block.
function blocksOf(ls, at) {
  const out = [];
  while (at < ls.length) {
    if (ls[at] !== "") throw new Error(`line ${at + 1}: an empty line before each block`);
    const m = /^(.+) \((\d+) (line|lines)\):$/.exec(ls[at + 1] ?? "");
    if (!m) throw new Error(`line ${at + 2}: a block head`);
    const n = Number(m[2]);
    if ((n === 1) !== (m[3] === "line") || String(n) !== m[2]) throw new Error(`line ${at + 2}: "1 line", else "<n> lines"`);
    const body = ls.slice(at + 2, at + 2 + n);
    if (body.length !== n) throw new Error(`line ${at + 2}: the block is shorter than it says`);
    out.push({ head: m[1], body });
    at += 2 + n;
  }
  return out;
}

/** §3.4 and §3.4.1. Returns the parts, or throws an Error whose message is the reason. */
export function parseAgreement(statement) {
  const ls = linesOf(statement), kind = ls[0];
  if (!KINDS.includes(kind)) throw new Error("unknown kind");
  let at = 1;
  const take = (key, re) => {
    const m = new RegExp(`^${key}: (.*)$`).exec(ls[at] ?? "");
    if (!m) return null;
    if (re && !re.test(m[1])) throw new Error(`${key}: malformed`);
    at++; return m[1];
  };
  const need = (key, re) => { const v = take(key, re); if (v === null) throw new Error(`line ${at + 1}: ${key}: expected`); return v; };

  if (kind === "b-agreement/v1") {
    const title = oneLine(need("title"), 200, "title"), parties = [];
    for (let i = 1; i <= 2; i++) {
      const m = new RegExp(`^(${NAME}|${ADDRESS}|${TAG}) (.+)$`).exec(need("party"));
      if (!m) throw new Error(`party ${i}: an @name, a B:address or a #tag, then a legal name`);
      const p = { i, id: m[1], legalName: oneLine(m[2], 200, "legal name") };
      if (p.id.startsWith("#")) {
        const s = new RegExp(`^(${NAME}) (.+)$`).exec(need("signer"));
        if (!s) throw new Error(`party ${i}: signer: an @name, then a legal name`);
        p.signer = s[1]; p.signerLegalName = oneLine(s[2], 200, "signer's legal name");
        p.role = oneLine(need("role"), 100, "role");
      } else if (/^(signer|role): /.test(ls[at] ?? "")) throw new Error(`party ${i}: only a #tag has a signer`);
      parties.push(p);
    }
    if (parties[0].id === parties[1].id) throw new Error("two parties, never the same one twice");
    const openUntil = need("open-until", MINUTE);
    // A reading: "a time" means a real one (the ports lean on Date.parse, which some engines let roll 02-30 into March).
    if (Number.isNaN(timeOf(openUntil))) throw new Error("open-until: not a time");
    const languages = [need("language", LANG)], second = take("language", LANG);
    if (second !== null) languages.push(second);
    if (languages[0] === languages[1]) throw new Error("two different languages");
    const governs = take("governs", LANG);
    if ((languages.length === 2) !== (governs !== null) || (governs && !languages.includes(governs))) throw new Error("governs: exactly when there are two languages, naming one of them");
    const amends = take("amends", HEX64), salt = need("salt", SALT), attachments = [];
    for (let a; (a = take("attachment")) !== null;) {
      const m = /^([0-9a-f]{64}) (.+)$/.exec(a);
      if (!m) throw new Error("attachment: a sha256, then a file name");
      attachments.push({ sha256: m[1], name: oneLine(m[2], 200, "file name") });
    }
    const blocks = blocksOf(ls, at);
    const want = languages.flatMap((l) => [`party 1 gives, ${l}`, `party 2 gives, ${l}`, `terms, ${l}`]);
    if (blocks.length !== want.length || blocks.some((b, n) => b.head !== want[n])) throw new Error(`the blocks, in order: ${want.join(" · ")}`);
    for (const b of blocks) if (b.head.includes("gives") && !b.body.some((l) => l.trim() !== "")) throw new Error(`${b.head}: empty (a side that gives nothing is a gift: use Thank)`);
    return { kind, title, parties, openUntil, languages, governs, amends, salt, attachments, blocks };
  }
  const agreement = need("agreement", HEX64);
  let from = null, disowns = null;
  if (kind === "b-agreement-notice/v1") {
    from = Number(need("from", /^party [12]$/).slice(6));
    // A reading: "a record number" is a decimal integer without leading zeros; 16 digits is what the two existing ports allow.
    const d = take("disowns", /^(0|[1-9]\d{0,15})$/); if (d !== null) disowns = Number(d);
  }
  const salt = need("salt", SALT), blocks = blocksOf(ls, at), head = kind === "b-agreement-end/v1" ? "reason" : "notice";
  if (blocks.length !== 1 || blocks[0].head !== head) throw new Error(`one block: ${head}`);
  if (kind === "b-agreement-notice/v1" && disowns === null && !blocks[0].body.some((l) => l.trim() !== "")) throw new Error("a notice says something, or disowns a record");
  return { kind, agreement, from, disowns, salt, blocks };
}

// ── §9.6: checking an agreement ──────────────────────────────────────────────────────────────────────────────────────────
// The report is CODES, never prose. `finding` is the first of `findings`, in this order (a reading: the rows co-occur, and the table gives no order;
// this one puts what makes the text unsafe to lean on first, and a missing press before a late one):
//   unreadable · unavailable · one-signer · offer-only · withdrawn-before-second · lapsed · not-confirmed · both-pressed
// Facts that stand beside the agreement are in `also`: both-ended, end-one-party, notice, withdrawal-after-both, amendment-chain.
// ⛔ Nothing here is read as fine when a read failed: a log, waiting list or registry that cannot be reached gives `unavailable`.
const sameClaim = (claim, d) => { try { return canonical(claim) === canonical(partyClaim(d)); } catch { return false; } };
const nameOf = (p) => p.signer ?? p.id;   // who presses: a person's own @name or address; for a #tag, the signer's @name
const unavailable = (why) => Object.assign(new Error("unavailable"), { unavailable: why });

async function loadLog(deps, notChecked) {
  const out = [];
  try {
    const raw = await readEntries(deps.get, deps.size);
    raw.forEach((b, pos) => out.push({ e: JSON.parse(text(b)), pos }));
  } catch { throw unavailable("log"); }
  if (typeof deps.waiting === "function") {
    let w;
    try { w = await deps.waiting(); if (!Array.isArray(w)) throw 0; } catch { throw unavailable("waiting"); }
    const have = new Set(out.map(({ e }) => e?.index));
    // A waiting record still carries the record key's signature, so it needs no trust in the list; the log wins where both hold an index.
    for (const e of w) if (e && !have.has(e.index)) out.push({ e, pos: Number.isInteger(e.index) ? e.index : Infinity });
  } else notChecked.push({ item: "waiting-list", why: "no reader given" });
  const seq = (x) => (Number.isInteger(x.e?.index) ? x.e.index : x.pos);
  const checked = [];
  for (const x of out) {
    const e = x.e;
    if (e?.t !== "record" && e?.t !== "withdraw") continue;
    if (await checkWitnessSignature(e, deps.trust)) checked.push({ e, at: seq(x) });
  }
  return checked.sort((a, b) => a.at - b.at);   // by log index, never by minute
}

/** Records of the family's press `d` (a record whose claim is exactly §3.4.2's), with a good witness signature. Any other tool or field is ignored. */
const pressesOf = (log, d) => log.filter(({ e }) => e.t === "record" && sameClaim(e.claim, d));

/** Is `key` listed for the name in this registry answer as of the press (§9.6 step 5)? Compared as times. */
function listedAt(answer, party, key, pressMs) {
  if (party.id.startsWith("B:") && answer?.name !== party.id) return { ok: false, why: "name-differs" };  // §9.4: an address redirected to an @name says nothing of the address
  const mine = (Array.isArray(answer?.keys) ? answer.keys : []).filter((k) => k?.key === key);
  if (!mine.length) return { ok: false, why: "key-not-listed" };
  let why = "bad-time";
  for (const k of mine) {
    const since = timeOf(k.since), until = k.until === null ? Infinity : timeOf(k.until);
    if (Number.isNaN(since) || Number.isNaN(until)) continue;
    if (pressMs >= since && pressMs < until) return { ok: true };
    why = pressMs < since ? "before-listing" : "removed-before";
  }
  return { ok: false, why };
}

async function evaluate(statement, input, ctx, seen, inChain = false) {
  const sha = hex(sha256(utf8(statement)));
  const base = { sha256: sha };
  let a;
  try { a = parseAgreement(statement); } catch (e) { return { ...base, finding: "unreadable", findings: ["unreadable"], why: e.message, parties: [], also: [], notChecked: [] }; }
  if (a.kind !== "b-agreement/v1") return { ...base, finding: "unreadable", findings: ["unreadable"], why: "not an agreement", parties: [], also: [], notChecked: [] };
  const notChecked = ctx.notChecked, also = [];
  const log = await ctx.log();
  const proofs = new Map();
  for (const p of input.proofs ?? []) if (p?.kind === "b-origin-proof" && p.version === 1 && Number.isInteger(p.index) && !proofs.has(p.index)) proofs.set(p.index, p);

  // Steps 2 and 3: find each party's press, open it.
  const parties = [];
  for (const p of a.parties) {
    const d = partyDigest(statement, p.i), cands = pressesOf(log, d);
    // A reading: anyone who holds the text can press d_i, so several records of one d_i can exist. The record a proof names decides; with no proof
    // the earliest. The others are counted, never used.
    const named = cands.find((c) => proofs.has(c.e.index));
    const pick = named ?? cands[0] ?? null;
    const row = { i: p.i, name: nameOf(p), record: pick ? pick.at : null, witnessedAt: pick?.e.witnessedAt ?? null, otherRecords: Math.max(0, cands.length - 1), key: null, confirmed: pick ? false : null, why: pick ? "no-proof" : "no-press", _at: pick?.at, _entry: pick?.e };
    if (pick && named) {
      let r; try { r = await checkReveal(pick.e, proofs.get(pick.e.index).opening, ctx.trust); } catch { r = { ok: false }; }
      if (r.ok) { row.key = r.passkeyPublicKey; row.why = null; } else row.why = "opening-failed";
    }
    parties.push(row);
  }
  // An amendment chain, within reason: the earlier texts are inputs (the log holds only fingerprints), each checked as above, earliest first.
  if (a.amends && !inChain) {
    const pool = new Map((input.earlier ?? []).map((t) => [hex(sha256(utf8(t))), t]));
    const chain = [];
    let want = a.amends, ok = true;
    while (want && !seen.has(want)) {
      seen.add(want);
      const t = pool.get(want);
      if (!t) { notChecked.push({ item: "amendment", amends: want, why: "that earlier text was not given" }); ok = false; break; }
      let prev; try { prev = parseAgreement(t); } catch { prev = null; }
      const r = await evaluate(t, { proofs: input.proofs }, { ...ctx, notChecked: [] }, seen, true);
      const sameParties = !!prev && prev.kind === "b-agreement/v1" && prev.parties.every((p, n) => p.id === a.parties[n].id);
      chain.unshift({ sha256: r.sha256, finding: r.finding, findings: r.findings, sameParties });
      want = prev?.amends ?? null;
    }
    if (chain.length) also.push({ finding: "amendment-chain", chain, complete: ok && !want });
  }
  const [p1, p2] = parties, pressed = parties.filter((p) => p.record !== null);
  const flat = () => parties.map(({ _at, _entry, ...r }) => r);
  const report = (findings, more = {}) => ({ ...base, finding: findings[0], findings, parties: flat(), also, notChecked, ...more });
  if (!pressed.length) { return report(["no-press"]); }   // a reading: the table has no row for no press at all; this is its own code

  // Step 4 and 5: two signers; names as of the press. Only the registry knows the names, so any throw is `unavailable`.
  const answers = new Map();
  const answer = async (n) => {
    if (!answers.has(n)) { try { answers.set(n, await ctx.lookup(n)); } catch { throw unavailable("registry"); } }
    return answers.get(n);
  };
  const both = pressed.length === 2;
  let oneSigner = false;
  if (both) {
    // A reading: one name on both sides is compared on the pressing names (a #tag's signer), as well as the keys, because `@ben` and `#cafe` signed for by `@ben` parse.
    if (p1.name === p2.name) oneSigner = true;
    if (p1.key && p1.key === p2.key) oneSigner = true;
  }
  for (const [n, row] of parties.entries()) {
    const party = a.parties[n], other = a.parties[1 - n];
    if (row.record === null) continue;
    if (party.signer) notChecked.push({ item: "signer-list", party: party.i, tag: party.id, signer: party.signer, why: "until that list is defined" });
    if (!row.key) continue;
    const pressMs = timeOf(row.witnessedAt);
    if (Number.isNaN(pressMs)) { row.why = "bad-time"; continue; }
    const own = listedAt(await answer(row.name), party, row.key, pressMs);
    row.confirmed = own.ok; row.why = own.ok ? null : own.why;
    // A reading: "neither is listed (step 5) for the other party" takes step 5's meaning of listed: as of this press, as times.
    if (both && other && !oneSigner && listedAt(await answer(nameOf(other)), other, row.key, pressMs).ok) oneSigner = true;
  }

  // Step 7 inputs, step 6: order by log index.
  const first = both ? (p1._at < p2._at ? p1 : p2) : pressed[0], second = both ? (first === p1 ? p2 : p1) : null;
  const withdrawals = log.filter(({ e }) => e.t === "withdraw");
  const wBefore = withdrawals.find(({ e, at }) => e.target === first._at && at > first._at && (!second || at < second._at));
  const findings = [];
  if (oneSigner) findings.push("one-signer");
  // A reading for an offer alone that was withdrawn: the row says "before <the other> pressed", which holds when no other press came; reported as that row, with no acceptance.
  if (!both && !wBefore) findings.push("offer-only");
  if (wBefore) findings.push("withdrawn-before-second");
  let inTime = null;
  if (second) {
    const t = timeOf(second.witnessedAt), close = timeOf(a.openUntil);
    if (Number.isNaN(t)) return report(["unreadable"], { why: "record-time" });
    inTime = t <= close;                       // as times, at or before the last minute
    if (!inTime) findings.push("lapsed");
  }
  if (pressed.some((p) => p.confirmed !== true)) findings.push("not-confirmed");
  if (!findings.length) findings.push("both-pressed");
  const details = { offer: { party: first.i, record: first._at }, acceptance: second ? { party: second.i, record: second._at, inTime } : null, withdrawal: wBefore ? { record: wBefore.at, target: wBefore.e.target } : null };

  // Step 7: afterwards. Counted only when both pressed, and only a press (or withdrawal) after the second press.
  if (second) {
    const after = (c) => c.at > second._at;
    for (const { e, at } of withdrawals) if (at > second._at && (e.target === first._at || e.target === second._at)) also.push({ finding: "withdrawal-after-both", record: at, target: e.target, recordStands: true });
    const ignored = [];
    const mine = (text2) => { try { const s = parseAgreement(text2); return s.agreement === sha ? s : null; } catch { return null; } };
    for (const t of input.ends ?? []) {
      const s = mine(t);
      if (!s || s.kind !== "b-agreement-end/v1") { ignored.push({ item: "end", why: "not an end of this agreement" }); continue; }
      const rs = [1, 2].map((i) => pressesOf(log, partyDigest(t, i)).find(after));
      if (rs[0] && rs[1]) also.push({ finding: "both-ended", records: [rs[0].at, rs[1].at] });
      else if (rs[0] || rs[1]) also.push({ finding: "end-one-party", party: rs[0] ? 1 : 2, record: (rs[0] ?? rs[1]).at });
      else ignored.push({ item: "end", why: "no press after the second press" });
      notChecked.push({ item: "end-press-keys", why: "the end statements' presses are not opened" });
    }
    for (const t of input.notices ?? []) {
      const s = mine(t);
      if (!s || s.kind !== "b-agreement-notice/v1") { ignored.push({ item: "notice", why: "not a notice of this agreement" }); continue; }
      const r = pressesOf(log, partyDigest(t, s.from)).find(after);
      if (r) also.push({ finding: "notice", from: s.from, record: r.at, disowns: s.disowns });
      else ignored.push({ item: "notice", why: "no press after the second press" });
    }
    if (ignored.length) details.ignored = ignored;
  }

  return report(findings, details);
}

/**
 * §9.6. `{ statement, proofs, ends?, notices?, earlier? }`: the text, the parties' proofs (§6), and optionally the end and notice texts and the earlier
 * texts of an amendment chain (a reading: the log holds fingerprints only, so a checker can look for a text only if it is given one).
 * `deps`: { trust, get, size } reads the log as `readEntries` does (its size from a checkpoint the caller has checked); `waiting?()` returns the waiting
 * list's records; `lookup(name)` returns the registry's answer for a name (§7.3: `{ name, keys: [{ key, record, since, until }] }`) or throws when it
 * cannot be reached. The name is as written in the statement (`@name`, `B:address`), or the signer's `@name` for a `#tag`.
 */
export async function checkAgreement({ statement, proofs, ends, notices, earlier }, deps) {
  const notChecked = [], ctx = { trust: deps.trust, lookup: deps.lookup, notChecked };
  let cache;
  ctx.log = async () => (cache ??= loadLog({ ...deps }, notChecked));
  try {
    const r = await evaluate(statement, { proofs, ends, notices, earlier }, ctx, new Set());
    return r;
  } catch (e) {
    if (e?.unavailable) return { sha256: typeof statement === "string" ? hex(sha256(utf8(statement))) : null, finding: "unavailable", findings: ["unavailable"], why: e.unavailable, parties: [], also: [], notChecked };
    throw e;
  }
}
