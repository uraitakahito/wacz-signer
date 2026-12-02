/**
 * The arguments that give the signing certificate its validity.
 *
 * Both ways of writing an already-expired identity are pinned here, because
 * only one of them runs on any given machine: the openssl in use decides
 * (round-trip.test.ts exercises whichever it is). 4.1 refuses `-days 0`, 3.0
 * has no `-not_after`, and a test that ran on just one of them would leave
 * the other branch untested everywhere.
 */
import { describe, expect, it } from "vitest";

import { validityArgs } from "../src/ca.js";

const NOW = new Date("2026-12-02T10:41:34.567Z");

describe("validityArgs", () => {
  it("counts days for a certificate that is still valid, whatever openssl offers", () => {
    expect(validityArgs(90, NOW, true)).toEqual(["-days", "90"]);
    expect(validityArgs(90, NOW, false)).toEqual(["-days", "90"]);
  });

  it("writes the dates for an expired one when openssl can take them", () => {
    // A second before now, not now: openssl counts the notAfter second as
    // valid, so a certificate ending at now verifies for the rest of it.
    expect(validityArgs(0, NOW, true)).toEqual([
      "-not_before", "20261202104133Z", "-not_after", "20261202104133Z",
    ]);
    expect(validityArgs(-2, NOW, true)).toEqual([
      "-not_before", "20261130104133Z", "-not_after", "20261130104133Z",
    ]);
  });

  it("keeps -days for an expired one on an openssl without -not_after", () => {
    expect(validityArgs(0, NOW, false)).toEqual(["-days", "0"]);
    expect(validityArgs(-2, NOW, false)).toEqual(["-days", "-2"]);
  });
});
