import { schema } from '@osd/config-schema';

/** The id of a configured Wazuh API host: letters, digits, "_", "-" and ".", never empty. */
// the length is part of the pattern: the schema's own length options are not applied next to a custom check
export const apiIdSchema = schema.string({
  validate: (value: string) =>
    /^[\w.-]{1,64}$/.test(value) ? undefined : 'must be the id of a configured Wazuh API (letters, digits, _ - .)',
});
