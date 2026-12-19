// More traps, JavaScript edition. All of these parse.

// Overlapping branches under a quantifier: a near-miss code can
// take exponential time to reject.
const codeRe = /^(a|aa)+$/;

// \b next to # asserts the opposite of what it looks like, so
// this fails on the very hashtags it was written for.
const hashtagRe = /\b#[\w]+/;

// Also matches 1x2, 1-2, and most other things with a middle.
const versionRe = /\d+.\d+/;
