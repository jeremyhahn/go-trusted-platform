import { describe, expectTypeOf, it } from 'vitest';

import type {
  SignCSRRequest as RootSignCSRRequest,
  VerifyCertificateRequest as RootVerifyCertificateRequest,
} from '../../index.js';
import type { SignCSRRequest, VerifyCertificateRequest } from '../../types/ca.js';

// package.json exposes the root barrel, so every CAService request type a
// caller passes must be exported from it, SignCSRRequest included.
describe('CA request type exports', () => {
  it('the root barrel exports SignCSRRequest next to VerifyCertificateRequest', () => {
    expectTypeOf<RootSignCSRRequest>().toEqualTypeOf<SignCSRRequest>();
    expectTypeOf<RootVerifyCertificateRequest>().toEqualTypeOf<VerifyCertificateRequest>();
  });
});
