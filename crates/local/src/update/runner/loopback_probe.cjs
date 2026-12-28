'use strict';

const assert = require('node:assert/strict');
const dgram = require('node:dgram');
const { once } = require('node:events');
const fs = require('node:fs');
const net = require('node:net');

async function probe() {
  assert.deepEqual(fs.readdirSync('/sys/class/net').sort(), ['lo']);
  const server = net.createServer(socket => socket.end('ping'));
  try {
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const client = net.createConnection(server.address().port, '127.0.0.1');
    let input = '';
    for await (const chunk of client) input += chunk.toString();
    assert.equal(input, 'ping');
  } finally {
    server.close();
  }
  // IANA documentation address. The isolated namespace has no outgoing route.
  await assert.rejects(once(net.createConnection(443, '192.0.2.1'), 'connect'), { code: 'ENETUNREACH' });
  const udp = dgram.createSocket('udp4');
  try {
    await assert.rejects(new Promise((resolve, reject) => {
      udp.send('probe', 443, '192.0.2.1', error => error ? reject(error) : resolve());
    }), { code: 'ENETUNREACH' });
  } finally {
    udp.close();
  }
  console.log('concierge: loopback only, TCP verified, external TCP and UDP unreachable');
}

const timer = setTimeout(() => process.exit(1), 3000);
probe().then(() => clearTimeout(timer), error => {
  console.error(error.message);
  process.exit(1);
});
