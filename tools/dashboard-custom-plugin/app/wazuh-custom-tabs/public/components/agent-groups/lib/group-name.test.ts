import { groupNameError } from './group-name';

describe('groupNameError', () => {
  it('accepts the names the Wazuh server API accepts', () => {
    expect(groupNameError('web-prod_01.eu')).toBeUndefined();
  });

  it('rejects invalid, reserved, too long and existing names', () => {
    expect(groupNameError('web prod')).toMatch(/letters, numbers/);
    expect(groupNameError('web/prod')).toMatch(/letters, numbers/);
    expect(groupNameError('')).toMatch(/letters, numbers/);
    expect(groupNameError('..')).toMatch(/cannot be/);
    expect(groupNameError('a'.repeat(129))).toMatch(/at most 128/);
    expect(groupNameError('default', ['default'])).toMatch(/already exists/);
  });
});
