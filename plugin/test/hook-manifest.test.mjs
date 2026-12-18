import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

test('manifest requests host-level blocking for prompts and pre-tool calls', async () => {
  const { hooks } = JSON.parse(await readFile(new URL('../hooks/hooks.json', import.meta.url), 'utf8'));
  for (const event of ['UserPromptSubmit', 'PreToolUse']) {
    const commands = hooks[event].flatMap((group) => group.hooks);
    assert.ok(commands.length > 0, event);
    for (const command of commands) assert.equal(command.onFailure, 'block', event);
  }
});
