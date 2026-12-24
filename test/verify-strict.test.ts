/**
 * Signatures that must not pass, and the ones that must (CAPTURE-78).
 *
 * Before v0.10.0 every case in the first half of this file came out `valid`:
 * a genuine signature over other data, a timestamp from an authority anyone
 * can run, a chain nobody was asked to trust. Each was a stage the verifier
 * skipped and then counted as passing — or, for the timestamp, an authority
 * vouching for itself. They are listed one by one so that each has to fail for
 * its own reason.
 *
 * The certificates are made on the spot (test/pki.ts), three levels deep, and
 * each level is broken on its own: a check that looks only at the leaf would
 * pass a fixture whose leaf and CA expired together.
 */
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { parseDatapackageDigest, splitPemChain, type SignedData } from "../src/signed-data.js";
import { verifySignedData, type VerifyOptions } from "../src/verify.js";
import { expired, makeChain, signWith, timestampFor, valid, type Chain, type ChainWindows } from "./pki.js";

const HASH = "sha256:3dd086a0be145d1108bf32a5cac7c4b4c046eb78365792d4bb28e9f43e3c6571";
const OTHER = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

let dir: string;
let n = 0;
const fresh = async (windows: ChainWindows, kind: "signer" | "tsa"): Promise<Chain> =>
  makeChain(join(dir, `chain-${String((n += 1))}`), windows, kind);
const allValid = (): ChainWindows => ({ root: valid(), intermediate: valid(), leaf: valid() });

let signer: Chain;
let tsa: Chain;
/** Signed by `signer`, timestamped by `tsa`, over HASH. Every stage can pass. */
let good: SignedData;

/** Everything a careful verifier brings: both roots and the hash of the data. */
const everything = (): VerifyOptions => ({
  trustRoots: [signer.rootCert],
  tsaRoots: [tsa.rootCert],
  dataHash: HASH,
});

const timestamped = async (signedData: SignedData, by: Chain): Promise<SignedData> => ({
  ...signedData,
  ...(await timestampFor(by, signedData.signature)),
});

beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), "wacz-signer-strict-"));
  signer = await fresh(allValid(), "signer");
  tsa = await fresh(allValid(), "tsa");
  good = await timestamped(await signWith(signer, HASH), tsa);
}, 120_000);

afterAll(async () => {
  await rm(dir, { recursive: true, force: true });
});

describe("a signature that should pass", () => {
  it("passes all five stages when the verifier brings both roots and the data's hash", async () => {
    const report = await verifySignedData(good, everything());

    expect(Object.values(report.stages).map((s) => s.status)).toEqual(["ok", "ok", "ok", "ok", "ok"]);
    expect(report.valid).toBe(true);
    // The token passed under a chosen root, so its instant is the one the chain is judged at.
    expect(report.stages.chain.detail).toContain("as of the timestamp");
  }, 60_000);
});

describe("binding: the genuine signature of other data", () => {
  it("fails when the data in hand is not what was signed", async () => {
    const report = await verifySignedData(good, { ...everything(), dataHash: OTHER });

    expect(report.stages.signature.status).toBe("ok");
    expect(report.stages.binding.status).toBe("failed");
    expect(report.stages.binding.detail).toContain(OTHER);
    expect(report.valid).toBe(false);
  }, 60_000);

  it("fails on the digest's own hash, with no data in hand", async () => {
    // A datapackage-digest.json whose outer `hash` is this archive's and whose
    // signedData is another archive's: wacz-validator's swap, seen from here.
    const options = everything();
    delete options.dataHash;
    const report = await verifySignedData(good, { ...options, statedHash: OTHER });

    expect(report.stages.binding.status).toBe("failed");
    expect(report.valid).toBe(false);
  }, 60_000);

  it("fails when the data matches the signature but not the digest it came in", async () => {
    const report = await verifySignedData(good, { ...everything(), statedHash: OTHER });

    expect(report.stages.binding.status).toBe("failed");
  }, 60_000);

  it("is skipped — and not valid — for a digest that agrees with itself and no data", async () => {
    // The 2026-11-05 case: r3's digest dropped into r2's place. It agrees with
    // itself, so only the data can tell, and without the data nothing passes.
    const options = everything();
    delete options.dataHash;
    const report = await verifySignedData(good, { ...options, statedHash: HASH });

    expect(report.stages.binding.status).toBe("skipped");
    expect(report.valid).toBe(false);
  }, 60_000);
});

describe("timestamp: an authority anyone can run", () => {
  it("fails a self-made authority's token against the chosen TSA root", async () => {
    const forger = await fresh(allValid(), "tsa");
    const forged = await timestamped(await signWith(signer, HASH), forger);

    const report = await verifySignedData(forged, everything());

    expect(report.stages.timestamp.status).toBe("failed");
    expect(report.valid).toBe(false);
    // Its claimed instant is not used once it has failed.
    expect(report.stages.chain.detail).toContain("its time is not used");
  }, 120_000);

  it("fails a token that does not cover this signature, even with no TSA root supplied", async () => {
    // Who issued a token needs a root; whether it covers this signature does
    // not. A token moved over from another signature is broken, not unanchored,
    // and allowing the timestamp to be skipped must not let it through.
    const other = await signWith(signer, OTHER);
    const moved = { ...good, ...(await timestampFor(tsa, other.signature)) };
    const options = everything();
    delete options.tsaRoots;

    const report = await verifySignedData(moved, { ...options, allowSkipped: ["timestamp"] });

    expect(report.stages.timestamp.status).toBe("failed");
    expect(report.valid).toBe(false);
  }, 60_000);

  it("is skipped, not ok, when no TSA root is supplied — even for a sound token", async () => {
    const options = everything();
    delete options.tsaRoots;
    const report = await verifySignedData(good, options);

    expect(report.stages.timestamp.status).toBe("skipped");
    expect(report.stages.timestamp.detail).toContain("no TSA roots supplied");
    expect(report.valid).toBe(false);
  }, 60_000);
});

describe("chain: nobody named a root", () => {
  it("is not valid when no root is supplied", async () => {
    const options = everything();
    delete options.trustRoots;
    const report = await verifySignedData(good, options);

    expect(report.stages.chain.status).toBe("skipped");
    expect(report.valid).toBe(false);
  }, 60_000);

  it("lets only the named stage go with allowSkipped", async () => {
    const noRoot = everything();
    delete noRoot.trustRoots;
    expect((await verifySignedData(good, { ...noRoot, allowSkipped: ["chain"] })).valid).toBe(true);

    // Allowing the chain to be skipped does not let a skipped binding through.
    const noRootNoData = { ...noRoot };
    delete noRootNoData.dataHash;
    expect((await verifySignedData(good, { ...noRootNoData, allowSkipped: ["chain"] })).valid).toBe(false);
    expect(
      (await verifySignedData(good, { ...noRootNoData, allowSkipped: ["chain", "binding"] })).valid,
    ).toBe(true);
  }, 120_000);

  it("never lets a failed stage go", async () => {
    const report = await verifySignedData(good, {
      ...everything(),
      dataHash: OTHER,
      allowSkipped: ["signature", "chain", "domain", "timestamp", "binding"],
    });

    expect(report.valid).toBe(false);
  }, 60_000);
});

describe("each level of the signing chain, broken on its own", () => {
  const cases: [string, () => ChainWindows][] = [
    ["the leaf", () => ({ root: valid(), intermediate: valid(), leaf: expired() })],
    ["the intermediate", () => ({ root: valid(), intermediate: expired(), leaf: valid() })],
    ["the root", () => ({ root: expired(), intermediate: valid(), leaf: valid() })],
  ];

  it.each(cases)("fails the chain stage when only %s has expired", async (_name, windows) => {
    const broken = await fresh(windows(), "signer");
    const signedData = await timestamped(await signWith(broken, HASH), tsa);

    const report = await verifySignedData(signedData, { ...everything(), trustRoots: [broken.rootCert] });

    expect(report.stages.signature.status).toBe("ok");
    expect(report.stages.timestamp.status).toBe("ok");
    expect(report.stages.chain.status).toBe("failed");
    expect(report.stages.chain.detail).toMatch(/expired/i);
    expect(report.valid).toBe(false);
  }, 120_000);
});

describe("each level of the authority's chain, broken on its own", () => {
  const cases: [string, () => ChainWindows][] = [
    ["the leaf", () => ({ root: valid(), intermediate: valid(), leaf: expired() })],
    ["the intermediate", () => ({ root: valid(), intermediate: expired(), leaf: valid() })],
    ["the root", () => ({ root: expired(), intermediate: valid(), leaf: valid() })],
  ];

  it.each(cases)("fails the timestamp stage when only %s has expired", async (_name, windows) => {
    const broken = await fresh(windows(), "tsa");
    const signedData = await timestamped(await signWith(signer, HASH), broken);

    const report = await verifySignedData(signedData, { ...everything(), tsaRoots: [broken.rootCert] });

    expect(report.stages.timestamp.status).toBe("failed");
    expect(report.valid).toBe(false);
  }, 120_000);
});

describe("the instant a token claims, on py-wacz's archive from 2022", () => {
  /**
   * Every certificate in it expired years ago; its token says January 2022.
   * Trusting the token's own last certificate makes it a chosen root here —
   * a decision the test makes out loud, the way a verifier that knows that
   * authority would.
   *
   * The signing chain's last certificate is a cross-signed root, not a
   * self-signed one, so the chain does not complete under it either way; what
   * the two cases tell apart is the instant the chain was judged at, which the
   * detail names.
   */
  const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), "fixtures");
  let signedData: SignedData;
  let signingRoot: string;
  let tsaRoot: string;

  beforeAll(async () => {
    const raw = await readFile(join(FIXTURES, "pywacz-signed.datapackage-digest.json"), "utf8");
    signedData = parseDatapackageDigest(JSON.parse(raw)).signedData!;
    signingRoot = splitPemChain(signedData.domainCert).at(-1)!;
    tsaRoot = splitPemChain(signedData.timestampCert!).at(-1)!;
  });

  it("judges the chain as of the token once its authority is trusted", async () => {
    const report = await verifySignedData(signedData, {
      trustRoots: [signingRoot],
      tsaRoots: [tsaRoot],
      allowSkipped: ["binding"],
    });

    expect(report.stages.timestamp.status).toBe("ok");
    expect(report.stages.chain.detail).toContain("as of the timestamp (2022-01-18");
  }, 60_000);

  it("judges it as of now when the token's authority is not trusted", async () => {
    const report = await verifySignedData(signedData, {
      trustRoots: [signingRoot],
      allowSkipped: ["timestamp", "binding"],
    });

    expect(report.stages.timestamp.status).toBe("skipped");
    expect(report.stages.chain.detail).toContain("as of now (the timestamp did not pass");
    expect(report.stages.chain.detail).not.toContain("2022");
  }, 60_000);
});
