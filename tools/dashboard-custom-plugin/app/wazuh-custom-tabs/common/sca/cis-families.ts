/*
 * Titles of the CIS benchmark sections ("families") are read from the `cis_family` entry that the
 * CIS-CAT bridge writes into each check. No table of titles is kept here, so a policy without that
 * entry shows the family by number only.
 */
export const getCisFamilyTitle = (
  _policyId?: string,
  _family?: string,
): string | undefined => undefined;
