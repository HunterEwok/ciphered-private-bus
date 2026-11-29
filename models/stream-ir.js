// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Preloaded into `quint compile --target=tlaplus` (node --require) for a
// model whose intermediate representation is larger than a JavaScript
// string can hold: Quint builds the whole JSON for Apalache as one string
// and fails with "Invalid string length". This hook writes the same JSON
// to the file named by the environment variable QJSON piece by piece, after
// Quint's own preparation for TLA+ (init as a predicate, runs removed), and
// ends the process. `apalache-mc parse --output=<Main>.tla <file>` then
// prints the TLA+ module, as the Apalache server would for Quint.
const fs = require('fs');
const Module = require('module');
const load = Module.prototype.require;
Module.prototype.require = function (id) {
  const m = load.apply(this, arguments);
  if (id !== 'json-bigint' || m.__streaming) return m;
  const stringify = m.stringify;
  m.stringify = function (obj, replacer) {
    if (!(obj && typeof obj === 'object' && obj.modules && process.env.QJSON)) return stringify.apply(this, arguments);
    const fd = fs.openSync(process.env.QJSON, 'w');
    const put = (s) => fs.writeSync(fd, s);
    put('{');
    let first = true;
    for (const key of Object.keys(obj)) {
      const value = obj[key];
      if (value === undefined) continue;
      if (!first) put(',');
      first = false;
      put(JSON.stringify(key) + ':');
      if (value && typeof value === 'object' && (value instanceof Map || key === 'types' || key === 'table' || key === 'effects')) {
        const entries = value instanceof Map ? [...value.entries()] : Object.entries(value);
        put('{');
        entries.forEach(([k, v], i) => { if (i) put(','); put(JSON.stringify(String(k)) + ':' + stringify(v, replacer)); });
        put('}');
      } else {
        put(stringify(value, replacer));
      }
    }
    put('}');
    fs.closeSync(fd);
    process.exit(0);
  };
  m.__streaming = true;
  return m;
};
