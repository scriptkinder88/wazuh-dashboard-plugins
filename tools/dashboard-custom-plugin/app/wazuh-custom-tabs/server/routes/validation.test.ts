import { apiIdSchema } from './validation';

describe('API host id', () => {
  it.each(['default', 'imposter', 'prod_api-1', 'a.b'])('accepts %s', id => {
    expect(apiIdSchema.validate(id)).toBe(id);
  });

  it.each(['', ' ', 'a b', '../x', 'a/b', 'x'.repeat(65), 'id;rm'])('refuses %j', id => {
    expect(() => apiIdSchema.validate(id)).toThrow();
  });
});
