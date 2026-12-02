/**
 * Keeping a URL's secrets out of the messages that name it.
 *
 * A timestamp authority's URL is the one place a secret reaches wacz-signer's
 * error messages: a login written into it (`https://user:pass@host/`), or a
 * token some authorities take in the query. Those messages are printed by the
 * CLI, returned in `serve`'s 502 body — which BrowserHive keeps verbatim in
 * `errorDetails` — and handed to library callers, so they are masked where
 * they are made rather than at each way out.
 *
 * Keys never get here: openssl names key files by path, not by content.
 *
 * Everything that masks a URL is in this file; src/sign.ts, where the messages
 * are made, calls only displayUrl, scrubText and scrubError.
 */

/**
 * `scheme://user:pass@` → `scheme://***@`, wherever it occurs in a text.
 *
 * Greedy up to the end of the authority (`/`, `?`, `#`, a space), because the
 * URL standard ends userinfo at the authority's *last* `@` — a password with a
 * raw `@` in it parses, and a pattern that stopped at the first `@` would leave
 * the rest of it showing.
 */
export const maskUrlLogins = (text: string): string =>
  text.replace(/(\b[a-z][a-z0-9+.-]*:\/\/)[^/?#\s]*@/gi, "$1***@");

/**
 * A URL as a message should show it: origin and path, without the login or
 * the query. One that does not parse is cut at its query or fragment and has
 * its login masked — "does not parse" says nothing about what it carries.
 */
export function displayUrl(url: string): string {
  try {
    const u = new URL(url);
    return `${u.origin}${u.pathname}`;
  } catch {
    return maskUrlLogins(url.replace(/[?#][\s\S]*$/, ""));
  }
}

/**
 * A text that may quote `url`, with each quotation replaced by displayUrl.
 *
 * Both spellings are looked for: the URL as given, and as the URL parser
 * writes it back (a `/` added after the host, a scheme lowercased), since
 * errors from fetch quote one or the other. Logins left over in any other form
 * are masked last.
 */
export function scrubText(text: string, url: string): string {
  const shown = displayUrl(url);
  let out = text.replaceAll(url, shown);
  try {
    out = out.replaceAll(new URL(url).href, shown);
  } catch {
    // Not a URL: only the spelling as given can occur.
  }
  return maskUrlLogins(out);
}

/** How far down a cause chain to copy. Real chains from fetch are two deep. */
const MAX_CAUSES = 8;

/**
 * A copy of an error and its causes with every message scrubbed of `url`.
 *
 * What a caller gets as `cause` is printed whole by `console.error` and by
 * most loggers — messages, stacks and nested causes — so the original objects
 * cannot be handed on: fetch's quote the URL as given. The copy keeps what a
 * caller would branch on, `name` and a string `code` (ECONNREFUSED and the
 * like), and its stack starts here rather than inside fetch.
 */
export function scrubError(err: unknown, url: string, depth = 0): Error {
  const source = err instanceof Error ? err : undefined;
  const message = scrubText(source?.message ?? String(err), url);
  const next = source?.cause;
  const copy =
    next !== undefined && depth < MAX_CAUSES
      ? new Error(message, { cause: scrubError(next, url, depth + 1) })
      : new Error(message);
  if (source !== undefined) copy.name = source.name;
  const code = (source as { code?: unknown } | undefined)?.code;
  if (typeof code === "string") Object.assign(copy, { code });
  return copy;
}
