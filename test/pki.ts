/**
 * Three-level certificate chains — root, intermediate, leaf — with a validity
 * window written for each, made on the spot in a temp directory.
 *
 * A chain check can go wrong in three independent places: the leaf, a
 * certificate in the middle, the anchor. One expired fixture cannot tell them
 * apart — a check that looks only at the leaf passes a fixture whose leaf and
 * CA expired together. So each level is broken on its own, with the other two
 * valid, and each has to fail on its own.
 *
 * `openssl ca` rather than `x509 -req`: it takes `-startdate` and `-enddate`
 * on every openssl in use (3.0 in the bookworm image, 3.5 in CI, 4.x on a Mac
 * with Homebrew), while `-not_before` and
 * `-not_after` arrived only in 3.4 (src/ca.ts, `validityArgs`). The keys are
 * made here and thrown away with the directory; nothing is committed.
 */
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { Openssl, writeExact } from "../src/openssl.js";
import type { SignedData } from "../src/signed-data.js";

export interface Window {
  notBefore: Date;
  notAfter: Date;
}

const DAY = 86_400_000;

/** Valid from yesterday for a year. */
export const valid = (now = new Date()): Window => ({
  notBefore: new Date(now.getTime() - DAY),
  notAfter: new Date(now.getTime() + 365 * DAY),
});

/** Valid for a while, ending yesterday. */
export const expired = (now = new Date()): Window => ({
  notBefore: new Date(now.getTime() - 30 * DAY),
  notAfter: new Date(now.getTime() - DAY),
});

export interface ChainWindows {
  root: Window;
  intermediate: Window;
  leaf: Window;
}

export interface Chain {
  rootCert: string;
  intermediateCert: string;
  leafCert: string;
  /** Path of the leaf's private key, inside the chain's directory. */
  leafKey: string;
  dir: string;
}

/** `YYYYMMDDHHMMSSZ`, which `openssl ca -startdate/-enddate` read. */
const asn1 = (date: Date): string => `${date.toISOString().slice(0, 19).replace(/[-:T]/g, "")}Z`;

const config = (dir: string, domain: string): string =>
  [
    "[ ca ]",
    "default_ca = ca_default",
    "[ ca_default ]",
    `database = ${join(dir, "index.txt")}`,
    `new_certs_dir = ${join(dir, "issued")}`,
    `serial = ${join(dir, "serial")}`,
    "default_md = sha256",
    "policy = policy_any",
    "unique_subject = no",
    "email_in_dn = no",
    "copy_extensions = none",
    "[ policy_any ]",
    "commonName = supplied",
    "[ v3_ca ]",
    "basicConstraints = critical,CA:TRUE",
    "keyUsage = critical,keyCertSign,cRLSign",
    "subjectKeyIdentifier = hash",
    "authorityKeyIdentifier = keyid:always",
    "[ v3_signer ]",
    "basicConstraints = critical,CA:FALSE",
    "keyUsage = critical,digitalSignature",
    `subjectAltName = DNS:${domain}`,
    "subjectKeyIdentifier = hash",
    "authorityKeyIdentifier = keyid:always",
    "[ v3_tsa ]",
    "basicConstraints = critical,CA:FALSE",
    "keyUsage = critical,digitalSignature,nonRepudiation",
    "extendedKeyUsage = critical,timeStamping",
    "subjectKeyIdentifier = hash",
    "authorityKeyIdentifier = keyid:always",
    "",
  ].join("\n");

/**
 * Make a chain under `dir`. `kind` picks the leaf's extensions: a signing
 * certificate for `domain`, or a timestamp authority's.
 */
export async function makeChain(
  dir: string,
  windows: ChainWindows,
  kind: "signer" | "tsa",
  domain = "sign.dev.local",
): Promise<Chain> {
  await mkdir(join(dir, "issued"), { recursive: true });
  await writeFile(join(dir, "index.txt"), "", "utf8");
  await writeFile(join(dir, "serial"), "1000\n", "utf8");
  const cnf = join(dir, "ca.cnf");
  await writeFile(cnf, config(dir, domain), "utf8");
  const openssl = new Openssl({ cwd: dir });

  const request = async (name: string, cn: string): Promise<void> => {
    await openssl.run(
      "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
      "-keyout", join(dir, `${name}.key`), "-out", join(dir, `${name}.csr`), "-subj", `/CN=${cn}`,
    );
  };
  const issue = async (
    name: string,
    issuer: string | undefined,
    extensions: string,
    window: Window,
  ): Promise<string> => {
    const by = issuer === undefined
      ? ["-selfsign", "-keyfile", join(dir, `${name}.key`)]
      : ["-cert", join(dir, `${issuer}.crt`), "-keyfile", join(dir, `${issuer}.key`)];
    await openssl.run(
      "ca", "-batch", "-notext", "-config", cnf, ...by,
      "-in", join(dir, `${name}.csr`), "-out", join(dir, `${name}.crt`),
      "-extensions", extensions,
      "-startdate", asn1(window.notBefore), "-enddate", asn1(window.notAfter),
    );
    return await openssl.text("x509", "-in", join(dir, `${name}.crt`));
  };

  await request("root", `test-${kind}-root`);
  const rootCert = await issue("root", undefined, "v3_ca", windows.root);
  await request("intermediate", `test-${kind}-intermediate`);
  const intermediateCert = await issue("intermediate", "root", "v3_ca", windows.intermediate);
  await request("leaf", kind === "signer" ? domain : `test-${kind}`);
  const leafCert = await issue("leaf", "intermediate", kind === "signer" ? "v3_signer" : "v3_tsa", windows.leaf);

  return { rootCert, intermediateCert, leafCert, leafKey: join(dir, "leaf.key"), dir };
}

/**
 * A `signedData` over `hash`, signed with the chain's leaf the way wacz-signer
 * signs: the hash string itself, ECDSA over sha256, base64 of the DER.
 * `domainCert` carries leaf and intermediate, not the root — the root is what
 * the verifier is meant to bring.
 */
export async function signWith(chain: Chain, hash: string, domain = "sign.dev.local"): Promise<SignedData> {
  const openssl = new Openssl({ cwd: chain.dir });
  await writeExact(join(chain.dir, "hash.txt"), hash);
  await openssl.run(
    "dgst", "-sha256", "-sign", chain.leafKey, "-out", join(chain.dir, "sig.der"), join(chain.dir, "hash.txt"),
  );
  const signature = (await openssl.text("base64", "-A", "-in", join(chain.dir, "sig.der"))).trim();
  return {
    hash,
    created: new Date().toISOString(),
    signature,
    domain,
    domainCert: chain.leafCert + chain.intermediateCert,
  };
}

/**
 * An RFC 3161 answer over `signature` (its base64 text, the way wacz-signer asks),
 * from an authority whose certificate is `tsa`'s leaf — `openssl ts -reply`
 * with no HTTP in between. The token carries leaf, intermediate and root, so a
 * verifier that takes the token's last certificate as the anchor is satisfied
 * by any authority at all; that is the case `--tsa-root` exists for.
 */
export async function timestampFor(
  tsa: Chain,
  signature: string,
): Promise<{ timeSignature: string; timestampCert: string }> {
  const openssl = new Openssl({ cwd: tsa.dir });
  const at = (name: string): string => join(tsa.dir, name);
  await writeFile(at("ts-certs.pem"), tsa.intermediateCert + tsa.rootCert, "utf8");
  await writeFile(at("ts-serial"), "01\n", "utf8");
  await writeFile(
    at("ts.cnf"),
    [
      "[ tsa_config ]",
      `serial = ${at("ts-serial")}`,
      `signer_cert = ${at("leaf.crt")}`,
      `certs = ${at("ts-certs.pem")}`,
      `signer_key = ${tsa.leafKey}`,
      "signer_digest = sha256",
      "default_policy = 1.2.3.4.1",
      "digests = sha256",
      "accuracy = secs:1",
      "",
    ].join("\n"),
    "utf8",
  );
  await writeExact(at("sig.b64"), signature);
  await openssl.run("ts", "-query", "-data", at("sig.b64"), "-sha256", "-cert", "-out", at("q.tsq"));
  await openssl.run(
    "ts", "-reply", "-config", at("ts.cnf"), "-section", "tsa_config",
    "-queryfile", at("q.tsq"), "-out", at("r.tsr"),
  );
  const timeSignature = (await openssl.text("base64", "-A", "-in", at("r.tsr"))).trim();
  return { timeSignature, timestampCert: tsa.leafCert + tsa.intermediateCert + tsa.rootCert };
}
