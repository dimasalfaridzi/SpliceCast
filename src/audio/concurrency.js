'use strict';

const { MAX_FFMPEG_CONCURRENCY, MAX_FFPROBE_CONCURRENCY } = require('../config/env');

const activeChildProcesses = new Set();

function createSemaphore(maxConcurrent, name = 'semaphore') {
  const limit = Math.max(1, Math.floor(Number(maxConcurrent) || 1));
  let active = 0;
  const waiters = [];

  function makeRelease() {
    let released = false;
    return () => {
      if (released) return;
      released = true;
      active = Math.max(0, active - 1);
      while (waiters.length > 0 && active < limit) {
        const next = waiters.shift();
        if (next && !next.settled) {
          next.settled = true;
          if (next.timer) clearTimeout(next.timer);
          active += 1;
          next.resolve(makeRelease());
        }
      }
    };
  }

  function acquire(timeoutMs = 15000) {
    if (active < limit) {
      active += 1;
      return Promise.resolve(makeRelease());
    }
    return new Promise((resolve, reject) => {
      const waiter = { settled: false, resolve, timer: null };
      if (timeoutMs > 0) {
        waiter.timer = setTimeout(() => {
          if (waiter.settled) return;
          waiter.settled = true;
          const idx = waiters.indexOf(waiter);
          if (idx !== -1) waiters.splice(idx, 1);
          reject(new Error(`${name} concurrency limit (${limit}) timed out after ${timeoutMs}ms`));
        }, timeoutMs);
        if (waiter.timer.unref) waiter.timer.unref();
      }
      waiters.push(waiter);
    });
  }

  function getStats() {
    return { name, limit, active, queued: waiters.length };
  }

  return { acquire, getStats };
}

function trackChildProcess(proc) {
  if (!proc) return proc;
  activeChildProcesses.add(proc);
  const untrack = () => {
    activeChildProcesses.delete(proc);
  };
  proc.once('close', untrack);
  proc.once('error', untrack);
  return proc;
}

function killAllChildProcesses(signal = 'SIGTERM') {
  for (const proc of Array.from(activeChildProcesses)) {
    try {
      proc.kill(signal);
    } catch (_) {}
    activeChildProcesses.delete(proc);
  }
}

const ffmpegSemaphore = createSemaphore(MAX_FFMPEG_CONCURRENCY, 'ffmpeg');
const ffprobeSemaphore = createSemaphore(MAX_FFPROBE_CONCURRENCY, 'ffprobe');

module.exports = {
  createSemaphore,
  ffmpegSemaphore,
  ffprobeSemaphore,
  trackChildProcess,
  killAllChildProcesses,
  activeChildProcesses,
};
