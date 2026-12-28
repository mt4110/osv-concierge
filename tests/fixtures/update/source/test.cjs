const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
assert.equal(process.getuid(), 10001);
assert.ok(!fs.existsSync('/var/run/docker.sock'));
assert.deepEqual(Object.keys(os.networkInterfaces()), ['lo']);
assert.throws(() => fs.writeFileSync('/etc/concierge-test', 'x'), { code: 'EROFS' });
assert.equal(require('concierge-fixture'), 7);
