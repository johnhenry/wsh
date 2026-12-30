import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnRunner } from '../src/server/exec.mjs';

const skip = process.platform === 'win32' && 'there are no process groups';

/** Run `command`; `until(text)` resolves when its output has `text`. */
function start(command) {
  const over = new AbortController();
  let output = '';
  let signal;
  const waiting = [];
  const ended = spawnRunner()(command, {
    user: 'test', env: {}, cols: 80, rows: 24, signal: over.signal,
    write: async (data) => {
      output += typeof data === 'string' ? data : new TextDecoder().decode(data);
      for (const w of waiting) if (output.includes(w.text)) w.done();
    },
    onInput() {}, onInputEnd() {},
    onSignal(cb) { signal = cb; },
  });
  return {
    ended, over, signal: (name) => signal(name), output: () => output,
    until: (text) => new Promise((done) => { if (output.includes(text)) done(); else waiting.push({ text, done }); }),
  };
}

const alive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };
const node = `"${process.execPath}"`;

describe('signals for a command of the default exec runner (#486)', { skip, timeout: 20_000 }, () => {
  it('reach the program that the shell started', async () => {
    // With something after it, every shell starts the program as a child.
    const run = start(`${node} -e 'process.on("SIGTERM", () => { console.log("got TERM"); process.exit(); }); setInterval(() => {}, 1000); console.log("pid " + process.pid + ".")'; echo after`);
    await run.until('.');
    const pid = Number(/pid (\d+)/.exec(run.output())[1]);
    // It holds the pipes, so the command would not end without it.
    const late = setTimeout(() => { if (alive(pid)) process.kill(pid, 'SIGKILL'); }, 5000);
    run.signal('TERM');
    assert.equal(await run.ended, 143);
    clearTimeout(late);
    assert.match(run.output(), /got TERM/);
  });

  it('do nothing when the name is unknown, or the shell has ended', async () => {
    const run = start('echo ready; read line');
    await run.until('ready');
    run.signal('NONSENSE');
    run.signal('KILL');
    assert.equal(await run.ended, 137);
    run.signal('TERM');
  });

  it('the end of the session leaves a program in the background alone, as before', async () => {
    const run = start('sleep 60 >/dev/null 2>&1 & echo "pid $!."; wait');
    await run.until('.');
    const pid = Number(/pid (\d+)/.exec(run.output())[1]);
    try {
      run.over.abort();
      assert.equal(await run.ended, 143);
      assert.ok(alive(pid), 'the background program goes on');
    } finally { try { process.kill(pid); } catch { /* it ended */ } }
  });
});
