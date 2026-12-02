/**
 * Secrets in a timestamp authority's URL stay out of the messages that name it.
 *
 * The messages are made in src/sign.ts and leave by three ways — the CLI's
 * stderr, `serve`'s 502 body, a library caller's catch — so the masking is
 * checked where they are made, on the error `sign` itself throws.
 */
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { initIdentity, type Identity } from "../src/ca.js";
import { displayUrl, maskUrlLogins } from "../src/redact.js";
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

  it("masks the login of one that does not parse", () => {
    expect(displayUrl("http://us:pw@[bad/ts")).toBe("http://***@[bad/ts");
  });
});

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

  it("names the authority without its login or token", async () => {
    // Port 1 answers nothing, and fetch refuses a URL with a login before that
    // matters — quoting the URL whole in its own message.
    const error = await sign(identity, {
      hash: `sha256:${"0".repeat(64)}`,
      tsaUrl: "http://tsa-user:p@ss-word@127.0.0.1:1/ts?token=s3cret-token",
    }).then(
      () => undefined,
      (err: unknown) => err,
    );

    expect(error).toBeInstanceOf(Error);
    const message = (error as Error).message;
    expect(message).toContain("the timestamp authority at http://127.0.0.1:1/ts ");
    for (const secret of ["tsa-user", "p@ss", "ss-word", "s3cret-token"]) {
      expect(message).not.toContain(secret);
    }
  }, 60_000);
});
