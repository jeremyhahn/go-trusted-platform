import { act, renderHook } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import { useLatestRead } from './use-latest-read';

// A read whose answer the test releases by hand.
function deferred<T>() {
  let resolve: (v: T) => void = () => {};
  let reject: (e: unknown) => void = () => {};
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe('useLatestRead', () => {
  it('drops an older read that answers after a newer one', async () => {
    const answers = [deferred<string>(), deferred<string>()];
    let call = 0;
    const { result } = renderHook(() => useLatestRead(() => answers[call++].promise));

    act(() => result.current.run());
    act(() => result.current.run());
    await act(async () => answers[1].resolve('new'));
    expect(result.current.data).toBe('new');

    await act(async () => answers[0].resolve('old'));
    expect(result.current.data).toBe('new');
    expect(result.current.isLoading).toBe(false);
  });

  it('drops the shown answer and every read in flight on invalidate', async () => {
    const answers = [deferred<string>(), deferred<string>()];
    let call = 0;
    const { result } = renderHook(() => useLatestRead(() => answers[call++].promise));

    act(() => result.current.run());
    await act(async () => answers[0].resolve('before'));
    expect(result.current.data).toBe('before');

    act(() => result.current.run());
    act(() => result.current.invalidate());
    expect(result.current.data).toBeUndefined();
    await act(async () => answers[1].reject(new Error('late')));
    expect(result.current.data).toBeUndefined();
    expect(result.current.error).toBeUndefined();
  });

  it('shows the latest read error without the previous data', async () => {
    const answers = [deferred<string>(), deferred<string>()];
    let call = 0;
    const { result } = renderHook(() => useLatestRead(() => answers[call++].promise));

    act(() => result.current.run());
    await act(async () => answers[0].resolve('ok'));
    act(() => result.current.run());
    const err = new Error('refused');
    await act(async () => answers[1].reject(err));
    expect(result.current.error).toBe(err);
    expect(result.current.data).toBeUndefined();
  });
});
