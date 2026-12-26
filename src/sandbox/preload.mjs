// Loaded before untrusted code. It routes `fetch` to the parent's broker and
// reports permission denials. It is a convenience, not the barrier: a payload
// that goes around it meets the Node permission model, which denies sockets,
// DNS, subprocesses, workers, addons and every path outside the workspace.
import dc from 'node:diagnostics_channel';

const send = process.send.bind(process);
const pending = new Map();
let nextId = 0;

process.on('message', (message) => {
  const waiter = pending.get(message?.id);
  if (!waiter) return;
  pending.delete(message.id);
  if (pending.size === 0) process.channel?.unref();
  if (message.error) {
    const error = new TypeError('fetch failed');
    error.cause = Object.assign(new Error(message.error), { code: message.error });
    waiter.reject(error);
  } else {
    waiter.resolve(new Response(message.body, { status: message.status }));
  }
});
process.channel?.unref();

globalThis.fetch = (input, init = {}) => new Promise((resolve, reject) => {
  nextId += 1;
  pending.set(nextId, { resolve, reject });
  process.channel?.ref();
  send({
    type: 'fetch',
    id: nextId,
    url: String(input?.url ?? input),
    method: String(init.method || input?.method || 'GET'),
    body: init.body == null ? '' : String(init.body),
  });
});

for (const kind of ['fs', 'net', 'child', 'worker', 'wasi', 'addon', 'inspector']) {
  dc.subscribe(`node:permission-model:${kind}`, (event) => {
    send({ type: 'denied', permission: String(event.permission), resource: String(event.resource ?? '') });
  });
}
