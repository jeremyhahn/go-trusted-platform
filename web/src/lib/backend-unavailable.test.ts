// backendUnavailableReason holds a control off only for a backend that is
// absent on this deployment: a 501, or the structured 503 carrying reason
// SERVICE_NOT_CONFIGURED. A bare 503 is a transient outage (Codex round 16).
import { describe, expect, it } from 'vitest';
import { backendUnavailableReason, errorMessage } from './backend-unavailable';

const notConfigured = { reason: 'SERVICE_NOT_CONFIGURED' };

describe('backendUnavailableReason', () => {
  it('answers the reason of a 501', () => {
    expect(backendUnavailableReason({ status: 501, message: 'no AddMember' })).toBe('no AddMember (HTTP 501)');
  });

  it('answers the reason of a SERVICE_NOT_CONFIGURED 503', () => {
    expect(backendUnavailableReason({ status: 503, message: 'IAM.PEP', details: notConfigured })).toBe(
      'IAM.PEP (HTTP 503)',
    );
  });

  it('treats a bare 503 as an ordinary error', () => {
    expect(backendUnavailableReason({ status: 503, message: 'try again' })).toBeUndefined();
  });

  it('rejects the discriminator under another status', () => {
    expect(backendUnavailableReason({ status: 500, message: 'x', details: notConfigured })).toBeUndefined();
  });

  it('treats other failures and non-objects as ordinary errors', () => {
    expect(backendUnavailableReason({ status: 500, message: 'boom' })).toBeUndefined();
    expect(backendUnavailableReason(new Error('boom'))).toBeUndefined();
    expect(backendUnavailableReason(null)).toBeUndefined();
  });
});

describe('errorMessage', () => {
  it('reads the message or falls back', () => {
    expect(errorMessage({ message: 'm' })).toBe('m');
    expect(errorMessage({}, 'fb')).toBe('fb');
  });
});
