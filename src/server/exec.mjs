/**
 * Default `exec` runner for `@johnhenry/wsh/server`: runs the command through
 * a shell with `node:child_process` and wires it to the session `io`.
 *
 * A custom runner has the same shape -- `run(command, io) => Promise<exitCode>`
 * -- so a restricted host (no real shell) can replace this wholesale.
 */

import { spawn } from 'node:child_process';
import { constants } from 'node:os';
import { pausing } from './flow.mjs';

const GROUPS = process.platform !== 'win32';
/** More than a pipe holds: what a shell has written before it ended is not longer. */
const MAX_IN_A_PIPE = 1024 * 1024;
/** Pipes that bring nothing for this long, and at most twice as long, are closed when the session is over and the shell is gone. */
const QUIET_MS = 500;
/** One that writes little, but often, is read for this many times `QUIET_MS`. The time that the client stands still does not count for it. */
const MAX_TURNS = 10;
/** A client that takes nothing for this many times `QUIET_MS` (30 s) then is not waited for any longer. */
const MAX_TURNS_HELD = 60;

/**
 * @param {{ cwd?: string, env?: object, shell?: boolean | string }} [opts]
 * @returns {(command: string, io: ExecIo) => Promise<number>}
 */
export function spawnRunner({ cwd, env, shell = true } = {}) {
  return (command, io) => new Promise((resolve) => {
    const writeErr = (data) => (io.writeErr ? io.writeErr(data) : io.write(data));
    let proc;
    try {
      proc = spawn(command, {
        shell,
        cwd,
        env: { ...(env ?? process.env), ...io.env },
        stdio: ['pipe', 'pipe', 'pipe'],
        // A process group of its own, so that a signal reaches what the shell started. On Windows there is none, and it would open a console window.
        detached: GROUPS,
      });
    } catch (err) {
      writeErr(`wsh: ${err.message}\n`).finally(() => resolve(127));
      return;
    }

    // The command waits when its output is not read, as over ssh.
    let held = false; // not `isPaused()`: a pipe that has ended can say so for good, and node resumes both when the shell exits
    const out = pausing({
      write: (chunk, isError) => (isError ? writeErr(new Uint8Array(chunk)) : io.write(new Uint8Array(chunk))),
      pause: () => { held = true; proc.stdout.pause(); proc.stderr.pause(); },
      resume: () => { held = false; proc.stdout.resume(); proc.stderr.resume(); },
    });
    proc.stdout.on('data', (chunk) => out(chunk));
    proc.stderr.on('data', (chunk) => out(chunk, true));
    proc.stdin.on('error', () => { /* process exited before stdin drained */ });
    // Settles when the command's pipe has taken it, or when nobody will.
    io.onInput((bytes) => new Promise((done) => { try { proc.stdin.write(bytes, () => done()); } catch { done(); /* exited */ } }));
    io.onInputEnd(() => { try { proc.stdin.end(); } catch { /* exited */ } });
    io.onSignal((name) => {
      // Not after the shell has ended: its number can belong to another program then.
      if (proc.pid === undefined || proc.exitCode !== null || proc.signalCode !== null) return;
      try { if (GROUPS) process.kill(-proc.pid, `SIG${name}`); else proc.kill(`SIG${name}`); } catch { /* exited or unknown */ }
    });
    // The session is over: the shell is told, not its group. What it started can outlive it. Once the shell is gone its own output is still read, and then
    // the pipes are closed: such a program ends when it writes on, as with ssh, and the host does not read for it for good.
    let closed = false;
    const letGo = () => {
      if (closed) return; // the pipes have ended before
      let left = MAX_IN_A_PIPE; let quiet = false; let turns = 0; let turnsHeld = 0;
      const over = () => { clearInterval(timer); for (const p of [proc.stdin, proc.stdout, proc.stderr]) p.destroy(); };
      const more = (chunk) => { quiet = false; left -= chunk.length; if (left < 0) over(); };
      const timer = setInterval(() => {
        if (held) { quiet = false; if (++turnsHeld === MAX_TURNS_HELD) over(); return; }
        turnsHeld = 0;
        if (quiet || ++turns === MAX_TURNS) over();
        quiet = true;
      }, QUIET_MS);
      timer.unref(); // a pipe that is read keeps the host running; one that is held up must not
      proc.stdout.on('data', more);
      proc.stderr.on('data', more);
      proc.once('close', () => clearInterval(timer));
    };
    io.signal.addEventListener('abort', () => {
      if (proc.exitCode !== null || proc.signalCode !== null) { letGo(); return; }
      proc.once('exit', letGo);
      try { proc.kill('SIGTERM'); } catch { /* exited */ }
    }, { once: true });

    proc.on('error', (err) => {
      writeErr(`wsh: ${err.message}\n`).finally(() => resolve(127));
    });
    proc.on('close', (code, signal) => {
      closed = true;
      resolve(code ?? (signal ? 128 + (constants.signals[signal] ?? 0) : 0));
    });
  });
}

/**
 * @typedef {object} ExecIo
 * @property {string} user - Authenticated username.
 * @property {Record<string,string>} env - Environment requested by the client.
 * @property {number} cols
 * @property {number} rows
 * @property {AbortSignal} signal - Aborts on client Close, disconnect or timeout.
 * @property {(data: Uint8Array | string) => Promise<void>} write - Send output; resolves when flow control accepts it: wait for it, or the output collects in memory.
 * @property {(data: Uint8Array | string) => Promise<void>} [writeErr] - The same for stderr: apart from the output where the client asked for that and the connection can (`exec-pipes`), else among it, as `write` sends it.
 * @property {(cb: (bytes: Uint8Array) => unknown) => void} onInput - Client stdin. Return a promise that settles when it was taken, and the client is held up meanwhile.
 * @property {(cb: () => void) => void} onInputEnd - Client closed stdin.
 * @property {(cb: (name: string) => void) => void} onSignal - Named signal (`INT`, `TERM`, ...).
 */
