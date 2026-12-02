/**
 * Secrets in a timestamp authority's URL stay out of the messages that name it.
 *
 * The messages are made in src/sign.ts and leave by three ways — the CLI's
 * stderr (test/cli.test.ts), `serve`'s 502 body and a library caller's catch,
 * where `console.error` prints the cause chain too. The last two are here.
 */
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { inspect } from "node:util";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { initIdentity, type Identity } from "../src/ca.js";
import { displayUrl, maskUrlLogins, scrubError, scrubText } from "../src/redact.js";
import { listen } from "../src/server.js";
import { sign } from "../src/sign.js";

describe("maskUrlLogins", () => {
  it("masks a login up to the authority's last @", () => {
    // The URL standard ends userinfo at the last @, so a password may hold a
    // raw one. Stopping at the first left "ss@" and the host's guess showing.
    expect(maskUrlLogins("at http://us:p@ss@127.0.0.1:1/ts failed")).toBe(
      "at http://***@127.0.0.1:1/ts failed",
    );
  });

  it("leaves a URL without a login, and a later path @, alone", () => {
    expect(maskUrlLogins("https://tsa.example/ts")).toBe("https://tsa.example/ts");
    expect(maskUrlLogins("https://tsa.example/u/@me")).toBe("https://tsa.example/u/@me");
  });
});

describe("displayUrl", () => {
  it("shows origin and path, without the login or the query", () => {
    expect(displayUrl("http://us:p@ss@127.0.0.1:1/ts?token=s3cret#x")).toBe("http://127.0.0.1:1/ts");
  });

  it("cuts the query and masks the login of one that does not parse", () => {
    expect(displayUrl("http://us:pw@[bad/ts?token=s3cret#x")).toBe("http://***@[bad/ts");
  });
});

describe("scrubText", () => {
  it("replaces the URL as given and as the parser writes it back", () => {
    // Given without a path; fetch and the URL parser add the "/".
    const url = "HTTP://u:pw@127.0.0.1:1?token=s3cret";
    expect(scrubText(`a ${url} b http://u:pw@127.0.0.1:1/?token=s3cret c`, url)).toBe(
      "a http://127.0.0.1:1/ b http://127.0.0.1:1/ c",
    );
  });
});

describe("scrubError", () => {
  it("copies the chain with scrubbed messages, keeping name and code", () => {
    const url = "http://u:pw@127.0.0.1:1/ts?token=s3cret";
    const inner = Object.assign(new Error(`connect ECONNREFUSED for ${url}`), { code: "ECONNREFUSED" });
    const outer = new TypeError(`fetch failed: ${url}`, { cause: inner });

    const copy = scrubError(outer, url);

    expect(copy.name).toBe("TypeError");
    expect(copy.message).toBe("fetch failed: http://127.0.0.1:1/ts");
    expect((copy.cause as Error & { code?: string }).code).toBe("ECONNREFUSED");
    expect(inspect(copy, { depth: 20 })).not.toMatch(/s3cret|u:pw/);
  });
});

/** The secrets every exit is checked for, and a URL carrying all of them. */
const SECRETS = ["tsa-user", "p@ss", "ss-word", "s3cret-token"];
const SECRET_URL = "http://tsa-user:p@ss-word@127.0.0.1:1/ts?token=s3cret-token";
const HASH = `sha256:${"0".repeat(64)}`;

const failure = (promise: Promise<unknown>): Promise<unknown> =>
  promise.then(
    () => undefined,
    (err: unknown) => err,
  );

describe("sign, against an authority whose URL carries secrets", () => {
  let dir: string;
  let identity: Identity;

  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), "wacz-signer-redact-"));
    identity = await initIdentity({ dir: join(dir, "id"), domain: "sign.dev.local" });
  }, 120_000);

  afterAll(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  // Each URL fails differently inside fetch: refused for its login before any
  // connection, refused by the connection (port 1 answers nothing), and not
  // parsed at all. Whatever console.error would print — message, stack, every
  // cause down the chain — is checked, not only the message.
  it.each([
    ["a login", SECRET_URL],
    ["a token alone", "http://127.0.0.1:1/ts?token=s3cret-token"],
    ["no parse", "http://tsa-user:p@ss-word@[bad/ts?token=s3cret-token"],
  ])("keeps %s out of everything the error carries", async (_, tsaUrl) => {
    const error = await failure(sign(identity, { hash: HASH, tsaUrl }));

    expect(error).toBeInstanceOf(Error);
    expect((error as Error).message).toContain("the timestamp authority at http://");
    const printed = inspect(error, { depth: 20 });
    for (const secret of SECRETS) expect(printed).not.toContain(secret);
  }, 60_000);

  it("keeps fetch's reason in the cause", async () => {
    // The reason "fetch failed" leaves out is one cause further down; the copy
    // has to keep it, or scrubbing would cost the diagnosis.
    const error = await failure(
      sign(identity, { hash: HASH, tsaUrl: "http://127.0.0.1:1/ts?token=s3cret-token" }),
    );

    const cause = (error as Error).cause as Error;
    expect(cause.message).toBe("fetch failed");
    expect(cause.cause).toBeInstanceOf(Error);
  }, 60_000);

  it("keeps the secrets out of serve's answer", async () => {
    // The 502 body is the third way out, and BrowserHive keeps it verbatim.
    const server = await listen({ identity, token: "t", tsaUrl: SECRET_URL }, 0);
    try {
      const port = (server.address() as AddressInfo).port;
      const res = await fetch(`http://127.0.0.1:${String(port)}/sign`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: "Bearer t" },
        body: JSON.stringify({ hash: HASH }),
      });

      expect(res.status).toBe(502);
      const body = await res.text();
      expect(body).toContain("the timestamp authority at http://127.0.0.1:1/ts ");
      for (const secret of SECRETS) expect(body).not.toContain(secret);
    } finally {
      await new Promise<void>((resolve) => server.close(() => { resolve(); }));
    }
  }, 60_000);
});
