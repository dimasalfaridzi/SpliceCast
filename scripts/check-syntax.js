'use strict';

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const rootDir = path.resolve(__dirname, '..');

function collectJsFiles(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === 'node_modules' || entry.name === '.git') continue;
      collectJsFiles(full, out);
    } else if (entry.isFile() && entry.name.endsWith('.js')) {
      out.push(full);
    }
  }
  return out;
}

const files = [
  path.join(rootDir, 'index.js'),
  path.join(rootDir, 'ecosystem.config.js'),
  ...collectJsFiles(path.join(rootDir, 'src')),
  ...collectJsFiles(path.join(rootDir, 'scripts')),
  ...collectJsFiles(path.join(rootDir, 'test')),
].filter((f, idx, arr) => fs.existsSync(f) && arr.indexOf(f) === idx);

let failures = 0;
for (const file of files) {
  const rel = path.relative(rootDir, file);
  const res = spawnSync(process.execPath, ['--check', file], { encoding: 'utf8' });
  if (res.status !== 0) {
    console.error(`[FAIL] ${rel}\n${res.stderr || res.stdout}`);
    failures++;
  } else {
    console.log(`[OK]   ${rel}`);
  }
}

if (failures > 0) {
  console.error(`\nSyntax check failed: ${failures} file(s) with errors.`);
  process.exit(1);
}
console.log(`\nSyntax check passed: ${files.length} file(s).`);
