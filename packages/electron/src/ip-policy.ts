import { z } from "zod";

export const ipIntervalSeconds = 5;
export const ipRetryDelayMs = 2000;
export const ipAttemptTimeoutMs = 4500;
export const ipAttempts = 3;
export const ipProbeTimeoutMs = 20000;
export const maxAllowedIps = 32;
export const publicIPv4Schema = z.ipv4().refine((value) => {
  const [a, b, c] = value.split(".").map(Number);
  return !(
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a !== undefined && a >= 224) ||
    (a === 100 && b !== undefined && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b !== undefined && b >= 16 && b <= 31) ||
    (a === 192 && (b === 168 || (b === 0 && (c === 0 || c === 2)))) ||
    (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
    (a === 203 && b === 0 && c === 113)
  );
});
export const publicIPv6Schema = z
  .ipv6()
  .transform((value, context) => {
    if (value.includes("%")) {
      context.addIssue({ code: "custom", message: "公网 IPv6 不含网卡区域标识" });
      return z.NEVER;
    }
    return new URL(`http://[${value}]`).hostname.slice(1, -1);
  })
  .refine((host) => {
    const [first = "", second = ""] = host.split(":");
    return (
      /^[23][0-9a-f]{3}$/u.test(first) &&
      !(first === "2001" && (Number.parseInt(second, 16) <= 0x1ff || second === "db8")) &&
      !(first === "2002") &&
      !(first === "3fff" && Number.parseInt(second || "0", 16) <= 0xfff)
    );
  }, "请填写有效的公网 IPv6");
export const publicIpSchema = z.union([publicIPv4Schema, publicIPv6Schema]);
export function exitIpSchema(ipv6: boolean) {
  return ipv6 ? publicIPv6Schema : publicIPv4Schema;
}
export const allowedIpsSchema = z
  .array(publicIpSchema)
  .max(maxAllowedIps)
  .refine((ips) => new Set(ips).size === ips.length, "允许地址有重复项");
