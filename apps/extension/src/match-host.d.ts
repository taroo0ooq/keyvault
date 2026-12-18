export function savedItemHost(url: string | null | undefined): string | null;

export function matchItemsForHost<T extends { url?: string | null }>(
  items: readonly T[],
  hostname: string,
): T[];
