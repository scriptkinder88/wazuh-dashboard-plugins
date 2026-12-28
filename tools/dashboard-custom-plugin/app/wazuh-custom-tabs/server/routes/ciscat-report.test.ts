import { formatGeneratedAt } from './ciscat-report';

describe('generation time of the register', () => {
  const at = new Date('2026-12-28T10:45:03Z');

  it('uses the time zone of the browser', () => {
    expect(formatGeneratedAt('Europe/Zurich', at)).toMatch(/28\/12\/2026, 11:45:03/);
    expect(formatGeneratedAt('UTC', at)).toMatch(/28\/12\/2026, 10:45:03/);
  });

  it('falls back to UTC when none is given, and to ISO when the zone is not valid', () => {
    expect(formatGeneratedAt(undefined, at)).toMatch(/10:45:03/);
    expect(formatGeneratedAt('Not/AZone', at)).toBe('2026-12-28T10:45:03.000Z');
  });
});
