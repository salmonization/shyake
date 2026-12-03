import {describe, expect, it} from 'vitest';
import {utf8} from '../src/bytes';
import {JsonError, parseJsonObject} from '../src/json';

function nested(depth: number, inner: string): string {
  return '{"x":' + '['.repeat(depth - 2) + inner + ']'.repeat(depth - 2) + '}';
}

describe('nesting depth (SPEC.md §9.1)', () => {
  it('accepts 64 levels with the body object at level 1', () => {
    expect(() => parseJsonObject(utf8(nested(64, '[]')))).not.toThrow();
    expect(() => parseJsonObject(utf8(nested(64, '{}')))).not.toThrow();
  });
  for (const inner of ['[]', '{}', '[1]', '{"a":1}']) {
    it(`rejects 65 levels when the innermost is ${inner}`, () => {
      expect(() => parseJsonObject(utf8(nested(65, inner)))).toThrow(JsonError);
    });
  }
});
