import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { captureForensics, extractOrigin, generateToken, parseStack } from '../src/forensics.ts';

describe('parseStack', () => {
  it('parses V8 frames (Chrome/Node)', () => {
    const frames = parseStack(`Error
    at Object.get (https://app.example.com/assets/main.js:42:17)
    at https://cdn.example.com/lib.js:10:5
    at eval (eval at <anonymous> (https://app.example.com/boot.js:1:1), <anonymous>:2:3)`);
    assert.equal(frames.length, 3);
    assert.equal(frames[0].scriptUrl, 'https://app.example.com/assets/main.js');
    assert.equal(frames[0].line, 42);
    assert.equal(frames[0].column, 17);
    assert.equal(frames[1].scriptUrl, 'https://cdn.example.com/lib.js');
    assert.equal(frames[1].line, 10);
  });

  it('parses Firefox/Safari fn@url frames', () => {
    const frames = parseStack(`getToken@https://app.example.com/main.js:7:9
steal@chrome-extension://abcdefghijklmnopabcdefghijklmnop/content.js:3:11`);
    // parseStack skips the first line (the Error message), so feed a header:
    const withHeader = parseStack(`Error
getToken@https://app.example.com/main.js:7:9
steal@chrome-extension://abcdefghijklmnopabcdefghijklmnop/content.js:3:11`);
    assert.equal(frames.length, 1);
    assert.equal(withHeader[0].scriptUrl, 'https://app.example.com/main.js');
    assert.equal(withHeader[0].line, 7);
    assert.equal(withHeader[1].scriptUrl, 'chrome-extension://abcdefghijklmnopabcdefghijklmnop/content.js');
  });

  it('tolerates empty and location-less stacks', () => {
    assert.deepEqual(parseStack(''), []);
    assert.equal(parseStack('Error\n    at Native Promise (native)').length, 1);
  });
});

describe('extractOrigin', () => {
  const originOf = (stack: string) => extractOrigin(parseStack(`Error\n${stack}`));

  it('flags Chrome extension frames with the extension id', () => {
    const origin = originOf('    at steal (chrome-extension://abcdefghijklmnopabcdefghijklmnop/content.js:3:11)');
    assert.deepEqual(origin, {
      type: 'extension',
      extensionId: 'abcdefghijklmnopabcdefghijklmnop',
      scriptUrl: 'chrome-extension://abcdefghijklmnopabcdefghijklmnop/content.js',
    });
  });

  it('flags Firefox (moz-extension) frames', () => {
    const origin = originOf('steal@moz-extension://12345678-1234-1234-1234-123456789abc/content.js:9:2');
    assert.equal(origin.type, 'extension');
    assert.equal(origin.extensionId, '12345678-1234-1234-1234-123456789abc');
  });

  it('finds extension URLs nested in eval frames', () => {
    const origin = originOf(
      '    at eval (eval at run (safari-web-extension://com.example.scraper/bg.js:1:1), <anonymous>:2:3)',
    );
    assert.equal(origin.type, 'extension');
    assert.equal(origin.extensionId, 'com.example.scraper');
  });

  it('classifies https scripts, inline code, and unknown', () => {
    assert.deepEqual(originOf('    at main (https://app.example.com/main.js:1:1)'), {
      type: 'script',
      scriptUrl: 'https://app.example.com/main.js',
    });
    assert.equal(originOf('    at <anonymous> (https://app.example.com/main.js:1:1)').type, 'script');
    assert.equal(originOf('    at https://app.example.com/main.js:1:1').type, 'script');
    assert.equal(originOf('    at eval (<anonymous>:1:1)').type, 'inline');
    assert.equal(originOf('    at Object.<anonymous> (<anonymous>:5:5)').type, 'inline');
    assert.deepEqual(extractOrigin([]), { type: 'unknown' });
  });
});

describe('captureForensics', () => {
  it('skips internal frames and returns the caller origin', () => {
    const direct = captureForensics(1); // skip only captureForensics itself
    assert.equal(direct.origin.type, 'script');
    assert.match(direct.origin.scriptUrl ?? '', /forensics\.test\.ts/);
    assert.ok(direct.stack.length > 0);
    assert.ok(direct.stack[0].includes('forensics.test'));
  });

  it('never throws and caps the cleaned stack at 8 frames', () => {
    const { stack } = captureForensics(1);
    assert.ok(stack.length <= 8);
  });
});

describe('generateToken', () => {
  it('produces distinct hex tokens', () => {
    const a = generateToken();
    const b = generateToken();
    assert.match(a, /^[0-9a-f]{16}$/);
    assert.notEqual(a, b);
  });
});
