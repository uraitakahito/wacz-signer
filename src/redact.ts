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
 * the query. One that does not parse is shown with only its login masked.
 */
export function displayUrl(url: string): string {
  try {
    const u = new URL(url);
    return `${u.origin}${u.pathname}`;
  } catch {
    return maskUrlLogins(url);
  }
}
