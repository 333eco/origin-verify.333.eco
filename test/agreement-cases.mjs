// The statements and cases b-poh-statements §3.4 and §3.4.1 accept and refuse, as data. §3.4.3's example and its end statement come from the spec; the
// refusals (each FOR ITS REASON) include every case the two existing parsers' own self-tests hold. No character is written as an escape in this
// source: they are built with String.fromCodePoint, so what the case holds is what the case says.
const U = (...cps) => String.fromCodePoint(...cps);

export const EXAMPLE = [
    "b-agreement/v1",
    "title: License to print one photograph",
    "party: B:7K3M-9XD2-QH4N Ana Example",
    "party: #examplecafe Example Cafe Co., Ltd.",
    "signer: @example Ben Example",
    "role: owner",
    "open-until: 2027-01-15T12:00Z",
    "language: en",
    "salt: 00112233445566778899aabbccddeeff",
    "",
    "party 1 gives, en (2 lines):",
    "A non-exclusive license to print the photograph \"Dawn on the river\" (its",
    "B-Origin record 48211) on the cafe's menus, for one year from the second press.",
    "",
    "party 2 gives, en (1 line):",
    "USD 120, paid by bank transfer within 7 days of the second press.",
    "",
    "terms, en (0 lines):",
].join("\n") + "\n";

export const endOf = (hash) => ["b-agreement-end/v1", `agreement: ${hash}`, "salt: ffeeddccbbaa99887766554433221100", "", "reason (1 line):", "The year is over and both sides are done."].join("\n") + "\n";
export const noticeOf = (hash, from, extra, body) => ["b-agreement-notice/v1", `agreement: ${hash}`, `from: party ${from}`, ...extra, "salt: 0123456789abcdef0123456789abcdef", "", ...body].join("\n") + "\n";

const swap = (a, b) => { if (!EXAMPLE.includes(a)) throw new Error("case is stale: " + a); return EXAMPLE.replace(a, b); };
const P2 = "party 2 gives, en (1 line):\nUSD 120, paid by bank transfer within 7 days of the second press.";
const KM = `party 1 gives, km (1 line):\n${U(0x1785, 0x17D2, 0x1794, 0x17B6, 0x1794, 0x17CB, 0x200B, 0x1798, 0x17BD, 0x1799)}\n\nparty 2 gives, km (1 line):\nUSD 120${U(0x200B, 0x1798, 0x17BD, 0x1799)}\n\nterms, km (0 lines):\n`;
const PEOPLE = "party: @anaexample Ana Example\nparty: @benexample Ben Example";
const TWO = "party: B:7K3M-9XD2-QH4N Ana Example\nparty: #examplecafe Example Cafe Co., Ltd.\nsigner: @example Ben Example\nrole: owner";
const HASH = "b".repeat(64);

/** `why` is a RegExp the refusal's reason must match: a case refused for another reason is a failure. */
export const ACCEPTED = [
    ["§3.4.3's example (a person and a business)", EXAMPLE],
    ["its end statement", endOf("0".repeat(64))],
    ["a head-shaped line inside a block stays body: the count ends a block", swap("party 2 gives, en (1 line):\nUSD 120", "party 2 gives, en (2 lines):\nterms, en (0 lines):\nUSD 120")],
    ["two languages, Khmer with zero-width spaces, governs", swap("language: en\n", "language: en\nlanguage: km\ngoverns: km\n") + "\n" + KM],
    ["amends", swap("salt: ", `amends: ${"a".repeat(64)}\nsalt: `)],
    ["two persons, @name and @name", swap(TWO, PEOPLE)],
    ["an attachment line", swap("salt: 00112233445566778899aabbccddeeff", `salt: 00112233445566778899aabbccddeeff\nattachment: ${"c".repeat(64)} menu.pdf`)],
    ["a notice that says something", noticeOf(HASH, 2, [], ["notice (1 line):", "The delivery came on 3 March."])],
    ["a notice that only disowns a record", noticeOf(HASH, 2, ["disowns: 48300"], ["notice (0 lines):"])],
    ["an end with an empty reason", endOf(HASH).replace("reason (1 line):\nThe year is over and both sides are done.", "reason (0 lines):")],
    ["terms with lines", swap("terms, en (0 lines):", "terms, en (2 lines):\nOne.\nTwo.")],
    ["a block line that is empty (a blank line inside a counted block)", swap("party 1 gives, en (2 lines)", "party 1 gives, en (3 lines)").replace("second press.\n", "second press.\n\n")],
];

export const REFUSED = [
    ["a count one too short", swap("(2 lines):", "(1 line):"), /empty line|block head|in order/],
    ["a count longer than the block", swap("terms, en (0 lines):", "terms, en (3 lines):"), /shorter than it says/],
    ["a side whose one line is empty", swap(P2, "party 2 gives, en (1 line):\n"), /^party 2 gives, en: empty/],
    ["a side of no lines", swap(P2, "party 2 gives, en (0 lines):"), /^party 2 gives, en: empty/],
    ["a side of only blank-looking lines is the same as empty", swap("party 1 gives, en (2 lines):\nA non-exclusive license to print the photograph \"Dawn on the river\" (its\nB-Origin record 48211) on the cafe's menus, for one year from the second press.", "party 1 gives, en (2 lines):\n\n"), /^party 1 gives, en: empty/],
    ["a no-break space", swap("USD 120,", `USD${U(0xA0)}120,`), /forbidden/],
    ["an em space", swap("USD 120,", `USD${U(0x2003)}120,`), /forbidden/],
    ["a right-to-left override", swap("USD 120", `USD ${U(0x202E)}021`), /forbidden/],
    ["a left-to-right mark", swap("USD 120", `USD ${U(0x200E)}120`), /forbidden/],
    ["an isolate", swap("USD 120", `USD ${U(0x2067)}120`), /forbidden/],
    ["a soft hyphen", swap("license", `li${U(0xAD)}cense`), /forbidden/],
    ["a tab", swap("USD 120,", "USD\t120,"), /forbidden/],
    ["a carriage return", EXAMPLE.replace(/\n/g, "\r\n"), /forbidden/],
    ["a line separator", swap("USD 120,", `USD${U(0x2028)}120,`), /forbidden/],
    ["a paragraph separator", swap("USD 120,", `USD${U(0x2029)}120,`), /forbidden/],
    ["a byte-order mark inside", swap("USD 120,", `USD${U(0xFEFF)}120,`), /forbidden/],
    ["a byte-order mark first", U(0xFEFF) + EXAMPLE, /forbidden/],
    ["a control character", swap("USD 120,", `USD${U(0x07)}120,`), /forbidden/],
    ["text not in NFC", swap("Ana Example", "Ana" + U(0x301) + " Example"), /NFC/],
    ["a trailing space", swap("one year from the second press.", "one year from the second press. "), /whitespace/],
    ["a line ending in a zero-width space", swap("one year from the second press.", "one year from the second press." + U(0x200B)), /whitespace/],
    ["two trailing newlines", EXAMPLE + "\n", /one newline/],
    ["no trailing newline", EXAMPLE.slice(0, -1), /one newline/],
    ["the same party twice", swap(TWO, "party: B:7K3M-9XD2-QH4N Ana Example\nparty: B:7K3M-9XD2-QH4N Ana Example"), /same one twice/],
    ["a signer for a person", swap("party: B:7K3M-9XD2-QH4N Ana Example", "party: B:7K3M-9XD2-QH4N Ana Example\nsigner: @example Ana Example"), /only a #tag/],
    ["a #tag with no signer", swap("signer: @example Ben Example\nrole: owner\n", ""), /signer/],
    ["a #tag with a signer and no role", swap("role: owner\n", ""), /role/],
    ["an unfolded @name as signer", swap("signer: @example", "signer: @Example.One"), /signer/],
    ["a party that is not a name, an address or a tag", swap("party: B:7K3M-9XD2-QH4N Ana Example", "party: Ana Example"), /party 1/],
    ["an address with a letter Crockford leaves out", swap("B:7K3M-9XD2-QH4N", "B:7K3M-9XD2-QH4U"), /party 1/],
    ["two languages and no governs", swap("language: en\n", "language: en\nlanguage: km\n"), /governs/],
    ["governs with one language", swap("language: en\n", "language: en\ngoverns: en\n"), /governs/],
    ["the same language twice", swap("language: en\n", "language: en\nlanguage: en\ngoverns: en\n"), /different languages/],
    ["blocks out of order", swap("party 1 gives, en (2 lines)", "party 2 gives, en (2 lines)"), /in order/],
    ["a block missing", swap("\nterms, en (0 lines):\n", ""), /in order/],
    ["no empty line before a block", swap("\nparty 2 gives", "party 2 gives"), /empty line/],
    ["a salt of the wrong length", swap("salt: 00112233445566778899aabbccddeeff", "salt: 00112233445566778899aabbccddee"), /salt: malformed/],
    ["an uppercase salt", swap("salt: 00112233445566778899aabbccddeeff", "salt: 00112233445566778899AABBCCDDEEFF"), /salt: malformed/],
    ["open-until with seconds", swap("2027-01-15T12:00Z", "2027-01-15T12:00:00Z"), /open-until: malformed/],
    ["open-until that is not a time", swap("2027-01-15T12:00Z", "2027-13-15T12:00Z"), /not a time/],
    ["an amends that is not a hash", swap("salt: ", "amends: abc\nsalt: "), /amends: malformed/],
    ["a title over 200 characters", swap("title: License to print one photograph", "title: " + "x".repeat(201)), /title/],
    ["a doubled space in a title", swap("one photograph", "one  photograph"), /title/],
    ["a role over 100 characters", swap("role: owner", "role: " + "x".repeat(101)), /role/],
    ["a block head with a wrong count word", swap("party 2 gives, en (1 line)", "party 2 gives, en (1 lines)"), /"1 line"/],
    ["a block count with a leading zero", swap("terms, en (0 lines)", "terms, en (00 lines)"), /"1 line"|block head/],
    ["an unknown kind", swap("b-agreement/v1\n", "b-agreement/v2\n"), /unknown kind/],
    ["an end with the wrong block", endOf(HASH).replace("reason (1 line)", "notice (1 line)"), /one block: reason/],
    ["an end with a bad agreement hash", endOf("zz"), /agreement: malformed/],
    ["a notice that says nothing and disowns nothing", noticeOf(HASH, 2, [], ["notice (0 lines):"]), /says something/],
    ["a notice from party 3", noticeOf(HASH, 3, [], ["notice (1 line):", "x"]), /from: malformed/],
    ["a notice that disowns a record with a leading zero", noticeOf(HASH, 1, ["disowns: 0123"], ["notice (0 lines):"]), /disowns: malformed/],
];

/** Where THIS parser is stricter than the two existing ports, on text no UTF-8 file or real calendar can hold. Reported, and pinned here. */
export const STRICTER = [
    ["open-until on a day the month does not have", swap("2027-01-15T12:00Z", "2027-02-30T12:00Z"), /not a time/],
    ["open-until at hour 24", swap("2027-01-15T12:00Z", "2027-01-15T24:00Z"), /not a time/],
    ["a lone surrogate (not UTF-8; it would be hashed as U+FFFD)", swap("USD 120,", "USD" + String.fromCharCode(0xD800) + "120,"), /well-formed/],
];
