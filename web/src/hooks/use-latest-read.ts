"use client";
import * as React from "react";

/** The state of a read whose answers are taken from its latest request only. */
export interface LatestRead<T> {
  data?: T;
  error?: unknown;
  isLoading: boolean;
  /** Start a read; it supersedes every read still in flight. */
  run: () => void;
  /** Drop the shown answer and every read still in flight. */
  invalidate: () => void;
}

interface ReadState<T> {
  data?: T;
  error?: unknown;
  isLoading: boolean;
}

/**
 * useLatestRead runs a read and shows only the answer of its latest request
 * (#2068). Each run and each invalidate bumps a request generation; an answer
 * that arrives for an older generation is dropped, so a slow read sent before
 * a TPM Clear can never put the erased keys back on screen after the read the
 * Clear started has answered.
 */
export function useLatestRead<T>(read: () => Promise<T>): LatestRead<T> {
  const [state, setState] = React.useState<ReadState<T>>({ isLoading: false });
  const readRef = React.useRef(read);
  // Declared before the caller's effects, so a read they start sees the
  // latest function.
  React.useEffect(() => {
    readRef.current = read;
  });
  const generation = React.useRef(0);
  const mounted = React.useRef(true);

  React.useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      generation.current += 1;
    };
  }, []);

  const run = React.useCallback(() => {
    generation.current += 1;
    const mine = generation.current;
    setState((prev) => ({ ...prev, isLoading: true }));
    const current = () => mounted.current && generation.current === mine;
    readRef.current().then(
      (data) => {
        if (current()) setState({ data, isLoading: false });
      },
      (error: unknown) => {
        if (current()) setState({ error, isLoading: false });
      },
    );
  }, []);

  const invalidate = React.useCallback(() => {
    generation.current += 1;
    setState({ isLoading: false });
  }, []);

  return { ...state, run, invalidate };
}
