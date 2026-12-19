import { describe, expect, it } from 'vitest';
import { isCanonicalToken, PrivacyError, PseudonymVault } from '../index';

describe('PseudonymVault', () => {
  it('assigns canonical [TYPE_N] tokens consistently for repeated and reformatted entities', () => {
    const vault = new PseudonymVault('sess-1');
    const e1 = vault.tokenize('EMAIL', 'john.rao@example.com');
    const e2 = vault.tokenize('EMAIL', 'JOHN.RAO@EXAMPLE.COM');
    const e3 = vault.tokenize('EMAIL', 'other@example.com');

    expect(e1).toBe('[EMAIL_1]');
    expect(e2).toBe('[EMAIL_1]');
    expect(e3).toBe('[EMAIL_2]');
    expect(isCanonicalToken(e1)).toBe(true);

    const p1 = vault.tokenize('PHONE', '+919876543210');
    const p2 = vault.tokenize('PHONE', '+91 98765 43210');
    expect(p1).toBe('[PHONE_1]');
    expect(p2).toBe('[PHONE_1]');

    const pan1 = vault.tokenize('PAN', 'abcde1234f');
    const pan2 = vault.tokenize('PAN', 'ABCDE1234F');
    expect(pan1).toBe('[PAN_1]');
    expect(pan2).toBe('[PAN_1]');
  });

  it('never shares a token between distinct entities or types', () => {
    const vault = new PseudonymVault('sess-2');
    const a = vault.tokenize('CARD', '4532 0151 1283 0366');
    const b = vault.tokenize('CARD', '5425 2334 3010 9903');
    const c = vault.tokenize('EMAIL', '4532@example.com');
    expect(new Set([a, b, c]).size).toBe(3);
  });

  it('rejects raw password values and supports semantic-only password tokens', () => {
    const vault = new PseudonymVault('sess-3');
    expect(() => vault.tokenize('PASSWORD', 'SuperSecret123!')).toThrow(PrivacyError);
    const t1 = vault.tokenizeSemanticField('PASSWORD', 'main:pwd1');
    const t2 = vault.tokenizeSemanticField('PASSWORD', 'main:pwd1');
    const t3 = vault.tokenizeSemanticField('PASSWORD', 'main:pwd2');
    expect(t1).toBe('[PASSWORD_1]');
    expect(t2).toBe('[PASSWORD_1]');
    expect(t3).toBe('[PASSWORD_2]');
  });

  it('prevents vault mappings from being serialized via JSON.stringify', () => {
    const vault = new PseudonymVault('sess-4');
    vault.tokenize('EMAIL', 'secret.canary@example.com');
    const serialized = JSON.stringify(vault);
    expect(serialized).not.toContain('secret.canary@example.com');
    expect(serialized).toContain('"redacted":true');
  });

  it('detects raw and reformatted leaks and clears mappings on reset', () => {
    const vault = new PseudonymVault('sess-5');
    vault.tokenize('CARD', '4532 0151 1283 0366');
    vault.tokenize('EMAIL', 'leak.test@example.com');

    expect(vault.containsRawValue('card was 4532-0151-1283-0366')).toBe(true);
    expect(vault.containsRawValue('card was 4532015112830366')).toBe(true);
    expect(vault.containsRawValue('sent to LEAK.TEST@EXAMPLE.COM')).toBe(true);
    expect(vault.containsRawValue('tokens [CARD_1] and [EMAIL_1]')).toBe(false);

    vault.reset();
    expect(vault.size).toBe(0);
    expect(vault.containsRawValue('leak.test@example.com')).toBe(false);
    expect(vault.tokenize('EMAIL', 'leak.test@example.com')).toBe('[EMAIL_1]');
  });
});
