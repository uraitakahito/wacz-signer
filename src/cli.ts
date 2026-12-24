#!/usr/bin/env node
/**
 * The command line.
 *
 * Deliberately a thin layer over the library, so that anything the library does
 * can be reproduced by hand: `--explain` prints every openssl invocation before
 * it runs. When a signature will not verify, being able to paste the exact
 * command into a shell is what separates a five-minute problem from an
 * afternoon of guessing which side is wrong.
 *
 * commander does the parsing. The parser this replaced was hand-rolled and let
 * four things through: `--flag=value` did not work, unknown flags were ignored
 * in silence, `--version` printed the usage text, and there was no per-command
 * help. The silent one was the dangerous one — `--singer-days 0` left
 * `--signer-days` at its 90-day default, so an identity meant to be already
 * expired came out valid, and verifying it passed.
 */
import { readFile, writeFile } from "node:fs/promises";
import { argv, exit, stderr, stdout } from "node:process";
import { Command, Option } from "commander";

import { initIdentity, identityPaths, loadIdentity } from "./ca.js";
import { maskUrlLogins } from "./redact.js";
import { listen } from "./server.js";
import { hashFile, sign, toDatapackageDigest } from "./sign.js";
import { parseDatapackageDigest, parseSignedData } from "./signed-data.js";
import { STAGES, verifySignedData, type StageName, type VerifyReport } from "./verify.js";
import { VERSION } from "./version.js";


interface GlobalOpts {
  explain?: boolean;
}

/** `--explain` is declared per command; this turns it into the library's hook. */
const explainer = (opts: GlobalOpts): ((cmd: string) => void) | undefined =>
  opts.explain === true ? (cmd) => stderr.write(`+ ${cmd}\n`) : undefined;

/**
 * Days accept 0 and negative values.
 *
 * An already-expired identity is the state every real signing certificate
 * reaches, and being able to produce one on purpose is why signer runs its own
 * CA at all. Rejecting anything below 1 here would remove the case the tool
 * exists for.
 */
const toDays = (value: string): number => {
  const n = Number(value);
  if (!Number.isInteger(n)) throw new Error(`expected a whole number of days, got "${value}"`);
  return n;
};

/** `--root` may be given more than once; each PEM is a trust anchor. */
const collect = (value: string, previous: string[]): string[] => [...previous, value];

/** `--allow-skipped chain,timestamp` — comma-separated, repeatable, each a stage's name. */
const toStages = (value: string, previous: StageName[]): StageName[] => {
  const names = value.split(",").map((n) => n.trim()).filter((n) => n !== "");
  for (const name of names) {
    if (!(STAGES as readonly string[]).includes(name)) {
      throw new Error(`unknown stage "${name}"; the stages are ${STAGES.join(", ")}`);
    }
  }
  return [...previous, ...(names as StageName[])];
};

const explainOption = new Option("--explain", "print every openssl command before running it");

async function cmdInit(opts: {
  dir: string;
  domain: string;
  signerDays: number;
  caDays: number;
  explain?: boolean;
}): Promise<void> {
  const onCommand = explainer(opts);
  const identity = await initIdentity({
    dir: opts.dir,
    domain: opts.domain,
    signerDays: opts.signerDays,
    caDays: opts.caDays,
    ...(onCommand === undefined ? {} : { onCommand }),
  });

  const p = identityPaths(identity.dir);
  stdout.write(`identity for ${opts.domain} in ${identity.dir}\n`);
  stdout.write(`  signing certificate  ${p.signerCert}\n`);
  stdout.write(`  trust root           ${p.caCert}\n`);
  stdout.write(`  timestamps           pass --tsa-url to sign; wacz-signer issues none\n`);
}

async function cmdSign(opts: {
  dir: string;
  hash?: string;
  file?: string;
  out?: string;
  tsaUrl?: string;
  explain?: boolean;
}): Promise<void> {
  const onCommand = explainer(opts);

  // Not `requiredOption` on either: exactly one of the two is needed, which
  // commander has no way to express. Written as a branch rather than a `??`
  // chain so the narrowing is the compiler's rather than an assertion's.
  let hash: string;
  if (opts.hash !== undefined) {
    hash = opts.hash;
  } else if (opts.file !== undefined) {
    hash = await hashFile(opts.file, ...(onCommand === undefined ? [] : [onCommand]));
  } else {
    stderr.write("wacz-signer: one of --hash or --file is required\n");
    exit(2);
  }

  const identity = await loadIdentity(opts.dir, onCommand);
  const signedData = await sign(identity, {
    hash,
    ...(opts.tsaUrl === undefined ? {} : { tsaUrl: opts.tsaUrl }),
    ...(onCommand === undefined ? {} : { onCommand }),
  });

  const json = `${JSON.stringify(toDatapackageDigest(signedData), null, 2)}\n`;
  if (opts.out === undefined) stdout.write(json);
  else await writeFile(opts.out, json, "utf8");
}

async function cmdVerify(opts: {
  file: string;
  root: string[];
  tsaRoot: string[];
  data?: string;
  allowSkipped: StageName[];
  allowExpired?: boolean;
  explain?: boolean;
}): Promise<void> {
  const onCommand = explainer(opts);

  const parsed: unknown = JSON.parse(await readFile(opts.file, "utf8"));
  // Accept either a whole datapackage-digest.json or a bare signedData, since
  // both turn up while debugging. The digest's own `hash` is kept: the binding
  // stage compares it with the one inside the signature.
  const digest =
    parsed !== null && typeof parsed === "object" && "signedData" in parsed
      ? parseDatapackageDigest(parsed)
      : undefined;
  const signedData = digest === undefined ? parseSignedData(parsed) : digest.signedData;
  if (signedData === undefined) {
    stderr.write(`wacz-signer: ${opts.file} has no signedData\n`);
    exit(1);
  }

  const roots = await Promise.all(opts.root.map((path) => readFile(path, "utf8")));
  const tsaRoots = await Promise.all(opts.tsaRoot.map((path) => readFile(path, "utf8")));
  const dataHash = opts.data === undefined ? undefined : await hashFile(opts.data, onCommand);

  const report = await verifySignedData(signedData, {
    trustRoots: roots,
    tsaRoots,
    ...(dataHash === undefined ? {} : { dataHash }),
    ...(digest === undefined ? {} : { statedHash: digest.hash }),
    allowSkipped: opts.allowSkipped,
    allowExpired: opts.allowExpired === true,
    ...(onCommand === undefined ? {} : { onCommand }),
  });

  printReport(report, opts.allowSkipped);
  exit(report.valid ? 0 : 1);
}

/**
 * serve が信号を受けてから、閉じ切れなくても終わるまでの猶予。開いたままの接続や、固まった
 * 処理を待ち続けて、コンテナの猶予（compose は 10 秒）に殺されるのを避ける。
 */
const HARD_EXIT_MS = 3_000;

async function cmdServe(opts: {
  dir: string;
  port: number;
  host: string;
  token?: string;
  tsaUrl?: string;
  tsaRoot: string[];
  allowExpired?: boolean;
  explain?: boolean;
}): Promise<void> {
  const onCommand = explainer(opts);
  const identity = await loadIdentity(opts.dir, onCommand);
  const tsaRoots = await Promise.all(opts.tsaRoot.map((path) => readFile(path, "utf8")));

  const server = await listen(
    {
      identity,
      trustRoots: [identity.rootCert],
      tsaRoots,
      allowExpired: opts.allowExpired === true,
      ...(opts.tsaUrl === undefined ? {} : { tsaUrl: opts.tsaUrl }),
      ...(opts.token === undefined ? {} : { token: opts.token }),
      ...(onCommand === undefined ? {} : { onCommand }),
    },
    opts.port,
    opts.host,
  );

  stdout.write(`wacz-signer serving ${identity.domain} on http://${opts.host}:${String(opts.port)}\n`);
  stdout.write(`  POST /sign    ${opts.token === undefined ? "(open)" : "(bearer token required)"}\n`);
  stdout.write(`  POST /verify\n`);
  // A server that timestamps with an authority it was not told to trust
  // answers "not valid" about its own signatures: say so once, at start.
  if (opts.tsaUrl !== undefined && tsaRoots.length === 0) {
    stderr.write(
      "wacz-signer: --tsa-url without --tsa-root: POST /verify reports the timestamp stage skipped, so not valid\n",
    );
  }

  // コンテナでは node が PID 1。PID 1 には既定の振る舞い（終了）しか持たない信号が届かないので、
  // handler が無いと SIGTERM を無視し、猶予の後に SIGKILL で殺される。受け付けを閉じ、処理中の
  // 署名を終えてから 0 で終わる。keep-alive で開いたままの接続は待たない。閉じ切れないときは数秒で 1。
  // 試験は test/cli.test.ts の「serve の止め方」。
  const stop = (signal: NodeJS.Signals): void => {
    stderr.write(`wacz-signer: ${signal} を受けた。受け付けを閉じて終わる\n`);
    setTimeout(() => exit(1), HARD_EXIT_MS).unref();
    server.close(() => exit(0));
    server.closeIdleConnections();
  };
  process.once("SIGTERM", stop);
  process.once("SIGINT", stop);
}

const MARK: Record<string, string> = { ok: "ok     ", failed: "FAILED ", skipped: "skipped" };

/**
 * The stages, then the verdict. A verdict that turned on skipped stages names
 * them: "not valid" with every line reading "ok" or "skipped" would otherwise
 * look like a contradiction, and the fix is a flag the reader has not passed.
 */
function printReport(report: VerifyReport, allowed: readonly StageName[]): void {
  for (const name of STAGES) {
    const stage = report.stages[name];
    stdout.write(`  ${MARK[stage.status] ?? stage.status}  ${name.padEnd(10)} ${stage.detail}\n`);
  }
  const skippedNames = STAGES.filter((name) => report.stages[name].status === "skipped");
  // Only the stages that made it not valid: listing an allowed one would
  // suggest a flag that is already there.
  const blocking = skippedNames.filter((name) => !allowed.includes(name));
  const anyFailed = STAGES.some((name) => report.stages[name].status === "failed");
  if (report.valid) {
    stdout.write(skippedNames.length === 0 ? "\nvalid\n" : `\nvalid (allowed to skip: ${skippedNames.join(", ")})\n`);
  } else if (!anyFailed && blocking.length > 0) {
    stdout.write(`\nnot valid (skipped: ${blocking.join(", ")})\n`);
  } else {
    stdout.write("\nnot valid\n");
  }
}

const program = new Command()
  .name("wacz-signer")
  .description(
    "Local wacz-auth signing, driven by openssl.\n" +
      "Every cryptographic step is an openssl invocation; --explain prints them.",
  )
  .version(VERSION);

program
  .command("init")
  .description("issue a CA and an ECDSA signing certificate")
  .requiredOption("--dir <dir>", "directory to hold the keys and certificates")
  .requiredOption("--domain <host>", "hostname the signing certificate is issued for")
  .option(
    "--signer-days <n>",
    "validity of the signing certificate. 0 or less makes an already-expired one, which is the case worth testing",
    toDays,
    90,
  )
  .option("--ca-days <n>", "validity of the CA certificate", toDays, 3650)
  .addOption(explainOption)
  .action(cmdInit);

program
  .command("sign")
  .description("produce a datapackage-digest.json for a hash")
  .requiredOption("--dir <dir>", "identity directory made by `wacz-signer init`")
  .option("--hash <sha256:hex>", "the hash to sign, exactly as it appears in datapackage.json")
  .option("--file <path>", "hash this file instead of passing --hash")
  .option("--out <path>", "write here instead of stdout")
  .option(
    "--tsa-url <url>",
    "RFC 3161 authority to timestamp the signature with. Without it the " +
      "signature carries no timestamp",
  )
  .addOption(explainOption)
  .action(cmdSign);

program
  .command("verify")
  .description(
    "check a signature in five stages: signature, chain, domain, timestamp, binding. " +
      "Valid only when every stage is ok; a skipped stage makes it not valid (exit 1) unless --allow-skipped",
  )
  .requiredOption("--file <path>", "a datapackage-digest.json, or a bare signedData")
  .option(
    "--root <pem>",
    "a PEM file to trust for the signing certificate. Repeatable. Without one the chain stage is skipped",
    collect,
    [],
  )
  .option(
    "--tsa-root <pem>",
    "a PEM file to trust for the timestamp authority. Repeatable. Without one the timestamp stage is " +
      "skipped: the certificates inside the token are not taken as a root",
    collect,
    [],
  )
  .option(
    "--data <path>",
    "the file the signature should cover (datapackage.json for a WACZ, replay.json for a replay bundle). " +
      "Its sha256 must equal signedData.hash. Without it the binding stage is skipped",
  )
  .option(
    "--allow-skipped <stages>",
    `stages whose "skipped" still counts as passing, comma-separated (${STAGES.join(", ")}). ` +
      "Named one by one, so that leaving out --root does not also let a signature of other data through",
    toStages,
    [],
  )
  .option(
    "--allow-expired",
    "accept an expired certificate. Signing certificates are short-lived by design, so this is the normal state by the time anyone verifies",
  )
  .addOption(explainOption)
  .action(cmdVerify);

program
  .command("serve")
  .description("an authsign-shaped HTTP service: POST /sign and POST /verify")
  .requiredOption("--dir <dir>", "identity directory made by `wacz-signer init`")
  .option("--port <n>", "port to listen on", (v) => Number(v), 8080)
  .option("--host <host>", "address to bind. Use 0.0.0.0 inside a container", "127.0.0.1")
  .option(
    "--tsa-url <url>",
    "RFC 3161 authority to timestamp signatures with. Without it signatures " +
      "carry no timestamp",
  )
  .option(
    "--token <token>",
    "bearer token required by POST /sign. Verification stays open, as it reveals nothing the archive does not",
  )
  .option("--allow-expired", "accept expired certificates when verifying")
  .option(
    "--tsa-root <pem>",
    "a PEM file POST /verify trusts for the timestamp authority. Repeatable. Without one its timestamp stage is skipped",
    collect,
    [],
  )
  .addOption(explainOption)
  .action(cmdServe);

/**
 * Exit codes are part of a CLI's contract, so they are mapped rather than
 * inherited.
 *
 * signer has always answered a usage error with 2 — the conventional code for
 * "you invoked me wrongly" — and a bare invocation with 0 and the usage text on
 * stdout. commander answers 1 to all of it and writes the help to stderr. A
 * script keying on either would break on a change that was supposed to be about
 * parsing.
 */
if (argv.length <= 2) {
  stdout.write(program.helpInformation());
  exit(0);
}

program.exitOverride();
for (const sub of program.commands) sub.exitOverride();

/**
 * What a failure leaves on stderr: the error's own message, prefixed.
 *
 * The messages that name a URL already mask it where they are made
 * (src/redact.ts); masking logins once more here covers a message that quotes
 * a URL some other way.
 */
const failureLine = (err: unknown): string =>
  `wacz-signer: ${maskUrlLogins(err instanceof Error ? err.message : String(err))}\n`;

try {
  await program.parseAsync(argv);
} catch (err) {
  // `code` is commander's (a string) or openssl's exit status (a number, on
  // OpensslError), so it is read as unknown.
  const { code } = err as { code?: unknown };
  // `--help` and `--version` reach here too, having already printed. They are
  // not errors.
  if (code === "commander.helpDisplayed" || code === "commander.version") exit(0);
  // commander has already printed its own complaint (unknown flag, missing
  // value). Anything else came out of a command — openssl refusing, a file not
  // there, a timestamp authority not answering — and used to end here as a bare
  // exit 2 with nothing said.
  if (!(typeof code === "string" && code.startsWith("commander."))) stderr.write(failureLine(err));
  exit(2);
}
