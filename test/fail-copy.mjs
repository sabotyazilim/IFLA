import { mock } from 'node:test';
import * as fs from 'node:fs/promises';

let copies = 0;
mock.module('node:fs/promises', {
  namedExports: {
    ...fs,
    async copyFile(...args) {
      copies++;
      if (copies === 2) throw new Error('injected copy failure');
      return fs.copyFile(...args);
    }
  }
});
const { build } = await import('../dist/core.js');
const [input, policy, planId, out, signingKey] = process.argv.slice(2);
try {
  await build({ input, policy, planId, out, signingKey });
  throw new Error('Expected the copy to fail');
} catch (error) {
  if (!error.message.includes('injected copy failure')) throw error;
}
