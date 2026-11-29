/* A timer callback can run before the wall-clock deadline on CI. */
const assert = require('node:assert/strict'),
  fs = require('node:fs'),
  vm = require('node:vm');
let now = 1000;
const timers = [];
const context = {
  window: {},
  TextEncoder,
  TextDecoder,
  AbortController,
  console,
  Date: class extends Date {
    static now() {
      return now;
    }
  },
  setTimeout(callback, delay) {
    const timer = { callback, delay };
    timers.push(timer);
    return timer;
  },
  clearTimeout() {},
};
vm.createContext(context);
for (const name of ['lossless-json', 'publication-v2'])
  vm.runInContext(fs.readFileSync(`infrastructure_impact/web/${name}.js`, 'utf8'), context);
(async () => {
  let signal;
  const pending = context.window.InfrastructurePublicationV2.consume(
    { deadline: 2000 },
    async (options) => {
      signal = options.signal;
      await options.operation.run(new Promise(() => {}));
    },
  );
  const first = timers.shift();
  assert.equal(first.delay, 1000);
  now = 1999;
  first.callback();
  assert.equal(signal.aborted, false, 'early callback must not turn a deadline into cancellation');
  const retry = timers.shift();
  assert.equal(retry.delay, 1);
  now = 2000;
  retry.callback();
  await assert.rejects(pending, /deadline/i);
  console.log('Early deadline timer is rescheduled until the stated deadline');
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
