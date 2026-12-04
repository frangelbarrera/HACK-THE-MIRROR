#!/usr/bin/env node
"use strict";

const { spawn, spawnSync } = require("node:child_process");

const command = process.platform === "win32"
  ? "hack-the-mirror-mcp.exe"
  : "hack-the-mirror-mcp";

const found = spawnSync(
  process.platform === "win32" ? "where" : "sh",
  process.platform === "win32" ? [command] : ["-c", `command -v ${command}`],
  { encoding: "utf8" }
);

if (found.status !== 0) {
  console.error(
    "No se encontró el motor Python. Instálalo con: " +
    'python -m pip install "hack-the-mirror[mcp]"'
  );
  process.exit(1);
}

const child = spawn(command, process.argv.slice(2), {
  stdio: "inherit",
  windowsHide: false
});

child.on("error", (error) => {
  console.error(`No se pudo iniciar ${command}: ${error.message}`);
  process.exit(1);
});

child.on("exit", (code, signal) => {
  if (signal) {
    process.exit(1);
  }

  process.exit(code === null ? 1 : code);
});