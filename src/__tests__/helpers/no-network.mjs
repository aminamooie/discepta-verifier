/**
 * Preloaded by no-network.test.ts (`node --import <this file> ...`). Every Node.js function that
 * can reach the network fails, and first writes its name to the file NO_NETWORK_LOG names, so a
 * call is on record even when the caller catches the error. The file's first line, "loaded", is
 * written once every function below has been replaced.
 *
 * Replaced: fetch and WebSocket (and EventSource, where Node has it); net.Socket's connect, which
 * every TCP and TLS connection goes through, and with it every HTTP, HTTPS and HTTP/2 request; a
 * server's listen; UDP sockets; DNS lookups, in their callback, promise and Resolver forms; and
 * child processes and worker threads, either of which could reach the network on a program's
 * behalf. Named imports, such as `import { lookup } from 'node:dns'`, get the replacements too.
 *
 * A block written in JavaScript cannot stop native code. The CLI and its three dependencies
 * (chalk, commander and tweetnacl) are JavaScript only.
 */

import { appendFileSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import childProcess from 'node:child_process';
import dgram from 'node:dgram';
import dns from 'node:dns';
import net from 'node:net';
import workerThreads from 'node:worker_threads';

const LOG = process.env.NO_NETWORK_LOG;
if (!LOG) throw new Error('no-network.mjs: NO_NETWORK_LOG must name the file that records each call');

/** Record the call, then return the error the replaced function throws. */
function refuse(name) {
  appendFileSync(LOG, `${name}\n`);
  return new Error(`Network access is blocked in this test: ${name}`);
}

/** Replace each named function of `target` with one that records the call and throws. */
function block(target, names, label) {
  for (const name of names) {
    if (typeof target[name] !== 'function') {
      throw new Error(`no-network.mjs: ${label}.${name} is not a function in this Node.js`);
    }
    target[name] = function blocked() {
      throw refuse(`${label}.${name}`);
    };
  }
}

/** A class whose constructor records the call and throws. */
function blockedClass(name) {
  return class {
    constructor() {
      throw refuse(name);
    }
  };
}

/** The lookup, resolve and reverse functions that are own properties of `target`. */
function dnsCalls(target) {
  return Object.getOwnPropertyNames(target).filter((name) => /^(lookup|resolve|reverse)/.test(name));
}

globalThis.fetch = function fetch() {
  return Promise.reject(refuse('fetch'));
};
for (const name of ['WebSocket', 'EventSource']) {
  if (name in globalThis) globalThis[name] = blockedClass(name);
}

block(net.Socket.prototype, ['connect'], 'net.Socket');
block(net.Server.prototype, ['listen'], 'net.Server');
block(dgram, ['createSocket'], 'dgram');
block(dgram.Socket.prototype, ['bind', 'connect', 'send'], 'dgram.Socket');
// dns.promises is the same object that node:dns/promises exports.
for (const [target, label] of [
  [dns, 'dns'],
  [dns.Resolver.prototype, 'dns.Resolver'],
  [dns.promises, 'dns.promises'],
  [dns.promises.Resolver.prototype, 'dns.promises.Resolver'],
]) {
  block(target, dnsCalls(target), label);
}
block(childProcess, ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync', 'fork'], 'child_process');
workerThreads.Worker = blockedClass('worker_threads.Worker');

syncBuiltinESMExports();
appendFileSync(LOG, 'loaded\n');
