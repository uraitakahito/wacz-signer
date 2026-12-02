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
 * the query.
 *
 * Only an http or https URL is trusted to the parser. Anything else is shown
 * by maskLoosely: a URL that does not parse, and one that parses into a scheme
 * nobody meant — `tsa-user:pw@host/ts`, written without `http://`, parses
 * with `tsa-user:` as its scheme and the password as the start of its path,
 * and its origin is "null".
 */
export function displayUrl(url: string): string {
  try {
    const u = new URL(url);
    if (u.protocol === "http:" || u.protocol === "https:") return `${u.origin}${u.pathname}`;
  } catch {
    // Falls through to maskLoosely.
  }
  return maskLoosely(url);
}

/**
 * Everything up to the last `@` masked, then cut at the query or fragment.
 *
 * A `scheme://` in front is kept; without one the mask starts at the
 * beginning. It does not ask where the authority ends: a raw `?`, `#` or `/`
 * in a password is often why a URL does not parse — the parser ends the
 * authority there and reads the password as a port — and cutting first would
 * cut the `@` away and leave the login showing. Masking too much costs nothing
 * here.
 */
function maskLoosely(url: string): string {
  const scheme = /^[a-z][a-z0-9+.-]*:\/\//i.exec(url)?.[0] ?? "";
  const rest = url.slice(scheme.length);
  const at = rest.lastIndexOf("@");
  const masked = at < 0 ? rest : `***@${rest.slice(at + 1)}`;
  return `${scheme}${masked.replace(/[?#][\s\S]*$/, "")}`;
}

/**
 * A text that may quote `url`, with each quotation replaced by displayUrl.
 *
 * Both spellings are looked for: the URL as the parser writes it back (a `/`
 * added after the host, a scheme lowercased) and as given, since errors from
 * fetch quote one or the other. The parser's goes first: it is the longer when
 * they differ, and the given one, matched first, would leave its tail behind.
 * Logins left over in any other form are masked last.
 */
export function scrubText(text: string, url: string): string {
  const shown = displayUrl(url);
  let out = text;
  try {
    out = out.replaceAll(new URL(url).href, shown);
  } catch {
    // Not a URL: only the spelling as given can occur.
  }
  return maskUrlLogins(out.replaceAll(url, shown));
}

/** How far down a cause chain to copy. Real chains from fetch are two deep. */
const MAX_CAUSES = 8;

/**
 * A copy of an error and its causes with every message scrubbed of `url`.
 *
 * What a caller gets as `cause` is printed whole by `console.error` and by
 * most loggers — messages, stacks and nested causes — so the original objects
 * cannot be handed on: fetch's quote the URL as given.
 *
 * The copy is a plain Error (an AggregateError stays one, with its `errors`
 * copied the same way, since its message is empty and its reasons are there).
 * It keeps `message`, `name` and a string `code` (ECONNREFUSED and the like),
 * and nothing else: `instanceof TypeError`, `errno`, `address` and the other
 * fields are gone, and its stack starts here rather than inside fetch. The
 * reason a person reads — "connect ECONNREFUSED 127.0.0.1:5999" — is in the
 * messages down the chain.
 */
export function scrubError(err: unknown, url: string, depth = 0): Error {
  const source = err instanceof Error ? err : undefined;
  const message = scrubText(source?.message ?? String(err), url);
  const deeper = depth < MAX_CAUSES;
  const next = source?.cause;
  const options = next !== undefined && deeper ? { cause: scrubError(next, url, depth + 1) } : {};
  const copy =
    source instanceof AggregateError && deeper
      ? new AggregateError(
          (source.errors as unknown[]).map((e) => scrubError(e, url, depth + 1)),
          message,
          options,
        )
      : new Error(message, options);
  if (source !== undefined) copy.name = source.name;
  const code = (source as { code?: unknown } | undefined)?.code;
  if (typeof code === "string") Object.assign(copy, { code });
  return copy;
}
