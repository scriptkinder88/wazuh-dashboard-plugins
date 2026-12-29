import { labelPolicy, policyFamily } from './policy-family';

describe('policy family', () => {
  it('recognises the bridge policies by name or id', () => {
    expect(policyFamily({ name: 'CIS Debian 12 v1.1.0 - TAILORED Level_1 Server (os-debian12)' })).toBe('ciscat');
    expect(policyFamily({ id: 'cis_rhel9_tailored_l1_server' })).toBe('ciscat');
    expect(policyFamily({ name: 'CIS-CAT Pro Assessor result' })).toBe('ciscat');
  });

  it('treats everything else as a standard Wazuh policy', () => {
    expect(policyFamily({ id: 'cis_debian12', name: 'Center for Internet Security Debian Family Linux Benchmark' })).toBe('standard');
    expect(policyFamily({})).toBe('standard');
  });

  it('puts the family in front of the name', () => {
    expect(labelPolicy({ name: 'X - TAILORED L1' })).toBe('[CIS-CAT Pro] X - TAILORED L1');
    expect(labelPolicy({ id: 'p1', name: 'Std' })).toBe('[Wazuh SCA standard] Std');
    expect(labelPolicy({ id: 'p2' })).toBe('[Wazuh SCA standard] p2');
  });
});
