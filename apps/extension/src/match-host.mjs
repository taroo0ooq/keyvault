function pageHost(hostname) {
  return hostname.trim().toLowerCase().replace(/\.$/, "").replace(/^www\./, "");
}

/** Host of a saved item URL, or null when the URL is missing or not a URL. */
export function savedItemHost(url) {
  const raw = (url ?? "").trim();
  if (!raw) return null;
  try {
    const parsed = new URL(
      raw.startsWith("http://") || raw.startsWith("https://") ? raw : `https://${raw}`,
    );
    const host = pageHost(parsed.hostname);
    return host || null;
  } catch {
    return null;
  }
}

/**
 * Autofill candidates for a page hostname.
 *
 * A saved item matches only when its URL host is the page host, or the page
 * host is a subdomain of that saved host. The item title is not a host: a
 * title such as "Bank" or "a" must not match every site whose name contains it.
 */
export function matchItemsForHost(items, hostname) {
  const host = pageHost(hostname);
  if (!host) return [];
  return items.filter((item) => {
    const saved = savedItemHost(item.url);
    if (!saved) return false;
    return saved === host || host.endsWith(`.${saved}`);
  });
}
