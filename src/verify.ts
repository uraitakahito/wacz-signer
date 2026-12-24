/**
 * Verification, in the four stages wacz-auth describes, and a fifth it leaves to
 * the reader: whether the signed hash is the hash of the data in hand.
 *
 * They are reported separately rather than as one boolean because the answers
 * mean different things. A signature that verifies against a certificate whose
 * chain does not reach a trusted root is not "invalid" in the way a tampered
 * archive is — the cryptography is intact and only the vouching authority is
 * unknown. Collapsing that into `false` throws away the distinction a reader
 * needs to decide what to do next.
 *
 * Every stage delegates to openssl. Nothing here interprets a certificate or a
 * signature itself.
 *
 * `valid` asks for every stage. A stage that could not be checked — no root to
 * judge the chain against, no TSA root for the timestamp, no data to compare
 * the hash with — leaves it false, because each of those is a way for a
 * signature somebody else made to pass: a self-made CA, a self-made timestamp
 * authority, the genuine signature of a different file (CAPTURE-78). Callers
 * that know what they skipped name those stages in `allowSkipped` — by name,
 * so that letting one go (no root for the chain) does not let the others go
 * with it.
 */
import { writeFile } from "node:fs/promises";
import { join } from "node:path";

import { Openssl, OpensslError, withTempDir, writeExact } from "./openssl.js";
import { splitPemChain, type SignedData } from "./signed-data.js";

export type StageStatus = "ok" | "failed" | "skipped";

/** The five stages, in the order a report lists them. */
export const STAGES = ["signature", "chain", "domain", "timestamp", "binding"] as const;
export type StageName = (typeof STAGES)[number];

export interface StageResult {
  status: StageStatus;
  /** One line, taken from openssl where it said something useful. */
  detail: string;
}

// #region VerifyReport
export interface VerifyReport {
  /**
   * True only when every stage is ok. A skipped stage makes it false too,
   * unless the caller named it in `allowSkipped`.
   */
  valid: boolean;
  stages: {
    /** Does `signature` verify against `hash` using the leaf certificate's key? */
    signature: StageResult;
    /** Does the certificate chain reach one of the supplied trust anchors? */
    chain: StageResult;
    /** Does `domain` match the certificate it claims? */
    domain: StageResult;
    /** Does the RFC 3161 token cover this signature, under one of the supplied TSA roots? */
    timestamp: StageResult;
    /** Is `hash` the hash of the data the caller holds (and of the digest's own `hash`)? */
    binding: StageResult;
  };
}
// #endregion VerifyReport

export interface VerifyOptions {
  /** PEM roots to trust. Without them the chain stage cannot pass. */
  trustRoots?: string[];
  /**
   * PEM roots of the timestamp authorities to trust. Without them the
   * timestamp stage cannot pass: the certificates inside the token are the
   * authority vouching for itself, and anyone can run an authority.
   */
  tsaRoots?: string[];
  /**
   * The hash of the data the signature should cover, as the caller computed
   * it (`sha256:<hex>`, the form `hashFile` returns). Without it the binding
   * stage cannot pass: a genuine signature over some other file verifies just
   * the same.
   */
  dataHash?: string;
  /**
   * The `hash` the digest file states next to its `signedData`
   * (datapackage-digest.json's own member). Compared with `signedData.hash`;
   * it is the file's claim, not something the caller computed, so on its own
   * it can fail the binding stage but not pass it.
   */
  statedHash?: string;
  /** Stages whose `skipped` still counts as passing. A failed stage never does. */
  allowSkipped?: readonly StageName[];
  /**
   * Skip the validity window entirely, for every certificate.
   *
   * Rarely what you want now. When the payload carries a timestamp, the chain
   * is checked as of the moment that token asserts, which is the question worth
   * asking — was the certificate valid *when it signed*. This flag asks nothing
   * about time at all, so it also accepts a certificate that had already
   * expired when it signed. Reach for it only when there is no token to anchor
   * to and you have established the signing date some other way.
   */
  allowExpired?: boolean;
  onCommand?: (commandLine: string) => void;
}

/**
 * The moment the token claims (`genTime`), used twice: the timestamp stage
 * judges the authority's own certificates as of it, and — once that stage has
 * passed under a TSA root the caller chose — the chain stage judges the signing
 * certificate as of it.
 *
 * A token that has not passed is not proof of anything: a self-made authority
 * can claim any instant. So until the timestamp stage is ok, the chain is
 * judged as of now, which is openssl's own default and the only honest answer
 * when nothing establishes when the signature was made.
 */
const claimedTime = async (
  signedData: SignedData,
  options: VerifyOptions,
): Promise<Date | undefined> => {
  if (signedData.timeSignature === undefined) return undefined;
  return timestampTime(signedData.timeSignature, options.onCommand);
};

const ok = (detail: string): StageResult => ({ status: "ok", detail });
const failed = (detail: string): StageResult => ({ status: "failed", detail });
const skipped = (detail: string): StageResult => ({ status: "skipped", detail });

/**
 * The line of openssl's output that names the problem.
 *
 * openssl prefixes some subcommands with banners ("Using configuration from …")
 * and warnings that are not the failure, so taking the first non-empty line
 * reports noise. Skip the known-uninteresting prefixes and prefer a line that
 * looks like a diagnosis.
 */
const NOISE = /^(Using configuration|Warning:|Usage|Loading|WARNING)/;

/** `error 10 at 0 depth lookup: certificate has expired` — the diagnosis. */
const DIAGNOSIS = /^error \d+ at \d+ depth lookup:/;

/** `error leaf.pem: verification failed` — the summary that follows it. */
const SUMMARY = "verification failed";

const firstLine = (err: unknown): string => {
  const text = err instanceof OpensslError ? err.stderr : String(err);
  const lines = text
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !NOISE.test(l));

  // `openssl verify` prints the reason, then a summary line that repeats none
  // of it. Taking the last line would report "verification failed" and drop
  // "certificate has expired", which is the only part worth reading.
  const diagnosis = lines.find((l) => DIAGNOSIS.test(l));
  if (diagnosis !== undefined) return diagnosis;

  const informative = lines.filter((l) => !l.endsWith(SUMMARY));
  return informative.at(-1) ?? lines.at(-1) ?? "failed";
};

/**
 * A report for input that could not be examined at all.
 *
 * One failed stage rather than four: the certificate is missing, which is a
 * single problem, and four failures would read as four.
 */
const unverifiable = (detail: string): VerifyReport => ({
  valid: false,
  stages: {
    signature: failed(detail),
    chain: skipped(detail),
    domain: skipped(detail),
    timestamp: skipped(detail),
    binding: skipped(detail),
  },
});

/** Whether a report with these stages is valid, under these options. */
const isValid = (stages: VerifyReport["stages"], options: VerifyOptions): boolean =>
  STAGES.every(
    (name) =>
      stages[name].status === "ok" ||
      (stages[name].status === "skipped" && (options.allowSkipped ?? []).includes(name)),
  );

export async function verifySignedData(
  signedData: SignedData,
  options: VerifyOptions = {},
): Promise<VerifyReport> {
  return withTempDir(async (dir) => {
    const openssl = new Openssl(
      options.onCommand === undefined ? { cwd: dir } : { cwd: dir, onCommand: options.onCommand },
    );

    let chain: string[];
    try {
      chain = splitPemChain(signedData.domainCert);
    } catch (err) {
      // A `domainCert` with nothing in it is a verification result, not a
      // program error: the caller asked whether an archive checks out, and the
      // answer is no. Throwing here would make the CLI exit on a stack trace
      // instead of printing a report, and would be indistinguishable from
      // openssl being missing.
      return unverifiable(firstLine(err));
    }
    const leaf = chain[0] ?? "";
    await writeFile(join(dir, "leaf.pem"), leaf, "utf8");

    // The rest of the chain plus any roots the caller trusts. openssl wants the
    // intermediates as `-untrusted` and the anchors as `-CAfile`.
    const intermediates = chain.slice(1);
    await writeFile(join(dir, "untrusted.pem"), intermediates.join(""), "utf8");
    await writeFile(join(dir, "roots.pem"), (options.trustRoots ?? []).join("\n"), "utf8");

    // The signed bytes are the hash string exactly as it appears — prefix
    // included, no trailing newline.
    await writeExact(join(dir, "hash.txt"), signedData.hash);
    await writeFile(join(dir, "sig.der"), Buffer.from(signedData.signature, "base64"));

    const signature = await verifySignature(openssl);
    const claimed = await claimedTime(signedData, options);
    const timestamp = await verifyTimestamp(openssl, dir, signedData, options, claimed);
    // The token's instant counts only once a chosen authority has vouched for it.
    const at = timestamp.status === "ok" ? claimed : undefined;
    const chainResult = await verifyChain(
      openssl,
      intermediates.length > 0,
      options,
      at,
      claimed !== undefined && at === undefined,
    );
    const domain = await verifyDomain(openssl, signedData.domain);
    const binding = verifyBinding(signedData, options);

    const stages = { signature, chain: chainResult, domain, timestamp, binding };
    return { valid: isValid(stages, options), stages };
  });
}

async function verifySignature(openssl: Openssl): Promise<StageResult> {
  try {
    // #region signature-stage
    await openssl.run("x509", "-in", "leaf.pem", "-pubkey", "-noout", "-out", "pub.pem");
    const out = await openssl.text(
      "dgst",
      "-sha256",
      "-verify",
      "pub.pem",
      "-signature",
      "sig.der",
      "hash.txt",
    );
    // #endregion signature-stage
    return out.includes("Verified OK")
      ? ok("signature matches the hash under the certificate's key")
      : failed(out.trim());
  } catch (err) {
    return failed(firstLine(err));
  }
}

async function verifyChain(
  openssl: Openssl,
  hasIntermediates: boolean,
  options: VerifyOptions,
  at: Date | undefined,
  claimUnused: boolean,
): Promise<StageResult> {
  if ((options.trustRoots ?? []).length === 0) {
    // Saying "skipped" rather than "failed" keeps the two apart: nobody named a
    // trust anchor, which is not the same as the chain not reaching one.
    return skipped("no trust roots supplied");
  }
  const argv = ["verify", "-CAfile", "roots.pem"];
  if (hasIntermediates) argv.push("-untrusted", "untrusted.pem");

  // Three answers to "valid when?", in the order they win. Appended, never
  // inserted: `--explain` output is asserted on by prefix.
  let asOf = claimUnused ? "as of now (the timestamp did not pass, so its time is not used)" : "as of now";
  if (options.allowExpired === true) {
    argv.push("-no_check_time");
    asOf = "validity window not checked";
  } else if (at !== undefined) {
    argv.push("-attime", String(Math.floor(at.getTime() / 1000)));
    asOf = `as of the timestamp (${at.toISOString()})`;
  }
  argv.push("leaf.pem");

  try {
    await openssl.run(...argv);
    return ok(`chain reaches a supplied trust root, ${asOf}`);
  } catch (err) {
    return failed(`${firstLine(err)} (${asOf})`);
  }
}

/**
 * Whether the signed `hash` is the hash of the data the caller holds.
 *
 * The signature stage checks the signature against `hash` as written, so a
 * genuine signature over a different file — another archive's, another
 * version's — passes it. Only the caller can say which bytes it means; this
 * compares, it does not read files (the CLI's `--data` hashes one).
 */
function verifyBinding(signedData: SignedData, options: VerifyOptions): StageResult {
  const { dataHash, statedHash } = options;
  if (dataHash !== undefined) {
    if (signedData.hash !== dataHash) {
      return failed(`signedData.hash (${signedData.hash}) is not the hash of the data (${dataHash})`);
    }
    if (statedHash !== undefined && statedHash !== dataHash) {
      return failed(`the digest's hash (${statedHash}) is not the hash of the data (${dataHash})`);
    }
    return ok("signedData.hash is the hash of the data supplied");
  }
  if (statedHash !== undefined && statedHash !== signedData.hash) {
    return failed(
      `signedData.hash (${signedData.hash}) is not the digest's hash (${statedHash}): ` +
        "the signature covers some other data",
    );
  }
  return skipped("no data supplied to compare signedData.hash with");
}

async function verifyDomain(openssl: Openssl, domain: string): Promise<StageResult> {
  try {
    // `-checkhost` applies the same name-matching rules a TLS client uses,
    // including wildcards and subjectAltName, rather than comparing the CN by
    // hand and getting those rules subtly wrong.
    const out = await openssl.text("x509", "-in", "leaf.pem", "-noout", "-checkhost", domain);
    return out.includes("does match")
      ? ok(`certificate is valid for ${domain}`)
      : failed(`certificate is not valid for ${domain}`);
  } catch (err) {
    return failed(firstLine(err));
  }
}

async function verifyTimestamp(
  openssl: Openssl,
  dir: string,
  signedData: SignedData,
  options: VerifyOptions,
  at: Date | undefined,
): Promise<StageResult> {
  if (signedData.timeSignature === undefined) {
    return skipped("no timeSignature");
  }

  // The token covers the base64 *text* of the signature, not its bytes.
  await writeExact(join(dir, "sig.b64"), signedData.signature);
  await writeFile(join(dir, "ts.tst"), Buffer.from(signedData.timeSignature, "base64"));

  const tsChain =
    signedData.timestampCert === undefined ? [] : splitPemChain(signedData.timestampCert);
  const tsRoots = options.tsaRoots ?? [];
  const chosen = tsRoots.length > 0;
  const NO_ROOTS = "no TSA roots supplied, so who issued the token was not checked";
  if (!chosen && tsChain.length === 0) return skipped(`${NO_ROOTS} (and no timestampCert)`);
  // The anchor is the caller's choice. Without one, who issued the token
  // cannot be said — an authority anyone can run vouching for itself is not a
  // timestamp — but whether the token covers this signature still can: the
  // token's own leaf is taken as the anchor with `-partial_chain`, so no path
  // has to be built and only the coverage and the token's own signature are
  // asked. A token that fails that is broken (or belongs to another signature)
  // and fails the stage; one that passes is reported skipped.
  await writeFile(
    join(dir, "ts-roots.pem"),
    chosen ? tsRoots.join("\n") : (tsChain.at(0) ?? ""),
    "utf8",
  );
  // Every certificate the token came with, as untrusted: they can complete a
  // path to a chosen root, never stand in for one.
  await writeFile(join(dir, "ts-chain.pem"), tsChain.join(""), "utf8");

  try {
    // #region timestamp-stage
    // No `-token_in`. What `timeSignature` carries is the whole TimeStampResp —
    // status wrapper included — not the bare token inside it. Reading it as a
    // token fails in ASN.1 with "wrong tag ... Type=PKCS7", which is not an
    // obvious way to be told you passed the wrong flag.
    const argv = ["ts", "-verify", "-data", "sig.b64", "-in", "ts.tst", "-CAfile", "ts-roots.pem"];
    if (tsChain.length > 0) argv.push("-untrusted", "ts-chain.pem");
    if (!chosen) argv.push("-partial_chain");
    // The authority's own certificate expires like any other, and a token
    // outlives it. Judging it as of the instant it asserts is what keeps an
    // archive checkable afterwards; judging it as of now discards every archive
    // that outlives its authority, which is the opposite of the point.
    let asOf = "as of now";
    if (options.allowExpired === true) {
      argv.push("-no_check_time");
      asOf = "validity window not checked";
    } else if (at !== undefined) {
      argv.push("-attime", String(Math.floor(at.getTime() / 1000)));
      asOf = `as of ${at.toISOString()}`;
    }
    // #endregion timestamp-stage

    const out = await openssl.text(...argv);
    if (!out.includes("Verification: OK")) return failed(out.trim());
    return chosen
      ? ok(`timestamp covers this signature under a supplied TSA root, ${asOf}`)
      : skipped(`${NO_ROOTS}; the token covers this signature under its own certificate, ${asOf}`);
  } catch (err) {
    return failed(firstLine(err));
  }
}

/** The time a timestamp token asserts, or undefined if it cannot be read. */
export async function timestampTime(
  timeSignature: string,
  onCommand?: (commandLine: string) => void,
): Promise<Date | undefined> {
  return withTempDir(async (dir) => {
    const openssl = new Openssl(onCommand === undefined ? { cwd: dir } : { cwd: dir, onCommand });
    await writeFile(join(dir, "ts.tst"), Buffer.from(timeSignature, "base64"));
    try {
      const out = await openssl.text("ts", "-reply", "-in", "ts.tst", "-text");
      const match = /^Time stamp: (.+)$/m.exec(out);
      if (match?.[1] === undefined) return undefined;
      const parsed = new Date(match[1]);
      return Number.isNaN(parsed.getTime()) ? undefined : parsed;
    } catch {
      return undefined;
    }
  });
}
