import { describe, expect, it } from "vite-plus/test";

import { settingsSchema } from "./index.ts";
import { parseIpResponse } from "./ip-source.ts";

describe("IPv6 proxy exit authorization", () => {
  const address = "2606:4700:4700::1111";
  it("requires an explicit IPv6 mode and normalizes equivalent allowed addresses", () => {
    const settings = { expectedIps: [address], intervalSeconds: 5, ipv6: true };
    expect(settingsSchema.parse(settings).expectedIps).toEqual([address]);
    expect(
      settingsSchema.parse({ ...settings, expectedIps: ["2606:4700:4700:0:0:0:0:1111"] })
        .expectedIps,
    ).toEqual([address]);
    expect(settingsSchema.safeParse({ ...settings, ipv6: false }).success).toBe(false);
    expect(settingsSchema.safeParse({ ...settings, expectedIps: ["8.8.8.8"] }).success).toBe(false);
    expect(
      settingsSchema.safeParse({
        ...settings,
        expectedIps: [address, "2606:4700:4700:0:0:0:0:1111"],
      }).success,
    ).toBe(false);
  });
  it.each([
    "::",
    "::1",
    "fd00::1",
    "fe80::1",
    "ff02::1",
    "::ffff:8.8.8.8",
    "2001:db8::1",
    "fe80::1%12",
  ])("rejects non-public IPv6: %s", (ip) => {
    expect(
      settingsSchema.safeParse({ expectedIps: [ip], intervalSeconds: 5, ipv6: true }).success,
    ).toBe(false);
  });
  it("parses the selected family without accepting a response from another family", () => {
    expect(parseIpResponse(`ip=${address}\nloc=US`, true)).toBe(address);
    expect(parseIpResponse('{"ip":"2606:4700:4700:0:0:0:0:1111"}', true)).toBe(address);
    expect(() => parseIpResponse("8.8.8.8", true)).toThrow();
    expect(() => parseIpResponse(address)).toThrow();
  });
});
