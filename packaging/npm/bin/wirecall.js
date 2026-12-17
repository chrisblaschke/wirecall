#!/usr/bin/env node
'use strict';

const { spawnSync } = require('node:child_process');
const { optionalDependencies, version } = require('../package.json');

const pkg = `@wirecall-cli/${process.platform}-${process.arch}`;
const exe = process.platform === 'win32' ? 'wirecall.exe' : 'wirecall';

let binary;
if (optionalDependencies[pkg]) {
  try {
    binary = require.resolve(`${pkg}/bin/${exe}`);
  } catch (error) {
    if (error.code !== 'MODULE_NOT_FOUND') throw error;
  }
}

if (!binary) {
  console.error(`Missing native binary for ${pkg}@${version}.
Install with Go once v${version} is available:
  go install github.com/chrisblaschke/wirecall/cmd/wirecall@v${version}
Or download the archive for your platform from https://github.com/chrisblaschke/wirecall/releases
and verify it against checksums.txt before extracting it.`);
  process.exit(1);
}

const child = spawnSync(binary, process.argv.slice(2), { stdio: 'inherit' });
if (child.error) {
  console.error(`wirecall: ${child.error.message}`);
  process.exit(1);
}
if (child.signal) process.kill(process.pid, child.signal);
else process.exitCode = child.status;
