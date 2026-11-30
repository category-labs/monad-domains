export function retry<T, S extends T>(
  label: string,
  fn: () => Promise<T>,
  predicate: (v: T) => v is S,
  timeoutMs?: number,
): Promise<S>;
export function retry<T>(
  label: string,
  fn: () => Promise<T>,
  predicate: (v: T) => boolean,
  timeoutMs?: number,
): Promise<T>;
export async function retry<T>(
  label: string,
  fn: () => Promise<T>,
  predicate: (v: T) => boolean,
  timeoutMs = 60_000,
): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  let lastError: unknown;
  for (;;) {
    try {
      const value = await fn();
      if (predicate(value)) return value;
      lastError = new Error(`predicate not satisfied (last value: ${String(value)})`);
    } catch (error) {
      lastError = error;
    }
    if (Date.now() > deadline) {
      throw new Error(
        `timeout waiting for ${label}: ${lastError instanceof Error ? lastError.message : String(lastError)}`,
      );
    }
    await new Promise((resolve) => setTimeout(resolve, 1_000));
  }
}
