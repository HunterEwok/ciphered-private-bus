// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Code hash of Quint sources: the first 12 hex digits of SHA-256 over the code
// only. Each file is read, every comment (from // outside a string to the end
// of the line) is dropped, trailing blanks and empty lines are dropped, and the
// remaining lines are joined with "\n", each file ending with "\n". A change of
// comments, blank lines or line endings (CRLF on Windows) keeps the hash; any
// change of code changes it. code_hash.py computes the same value.
//
// Usage: node code-hash.js file.qnt [file.qnt ...]
"use strict";
const fs = require("fs"), crypto = require("crypto");

function codeLines(text) {
  const out = [];
  for (const raw of text.split(/\r?\n/)) {
    let line = "", inStr = false;
    for (let i = 0; i < raw.length; i++) {
      const ch = raw[i];
      if (ch === '"') inStr = !inStr;
      if (!inStr && ch === "/" && raw[i + 1] === "/") break;
      line += ch;
    }
    line = line.replace(/\s+$/, "");
    if (line !== "") out.push(line);
  }
  return out;
}

function codeHash(files) {
  const h = crypto.createHash("sha256");
  for (const f of files) h.update(codeLines(fs.readFileSync(f, "utf8")).map((l) => l + "\n").join(""), "utf8");
  return h.digest("hex").slice(0, 12);
}

if (require.main === module) {
  if (process.argv.length < 3) { console.error("usage: node code-hash.js file.qnt [...]"); process.exit(2); }
  console.log(codeHash(process.argv.slice(2)));
}
module.exports = { codeHash };
