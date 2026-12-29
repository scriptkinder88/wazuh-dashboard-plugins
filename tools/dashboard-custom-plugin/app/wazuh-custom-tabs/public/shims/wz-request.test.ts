import { describeError } from './wz-request';

describe('describeError', () => {
  it('keeps the message of an ordinary failure', () => {
    expect(describeError({ body: { message: 'Timeout' } })).toBe('Timeout');
    expect(describeError(new Error('boom'))).toBe('boom');
    expect(describeError({})).toBe('Unexpected error');
  });

  it('says a 403 is a permission problem even when the message does not', () => {
    expect(describeError({ res: { status: 403 }, body: { message: 'Resource type: agent:id' } })).toBe(
      'Permission denied: Resource type: agent:id',
    );
    expect(describeError({ response: { status: 403 }, message: 'x' })).toBe('Permission denied: x');
  });

  it('does not repeat the prefix the Wazuh API already put', () => {
    expect(
      describeError({ res: { status: 403 }, body: { message: 'Permission denied: Resource type: agent:id' } }),
    ).toBe('Permission denied: Resource type: agent:id');
  });

  it('recognises a refusal by its text when the status is lost', () => {
    expect(describeError({ message: 'You are not allowed to edit groups' })).toBe(
      'Permission denied: You are not allowed to edit groups',
    );
  });
});
