import { z } from "zod";

import { publicIpSchema, exitIpSchema } from "./ip-policy.ts";

export const claudeIpEndpoint = "https://claude.ai/cdn-cgi/trace";
export const ipSources = [
  { label: "Claude AI（默认）", url: claudeIpEndpoint },
  { label: "ipify", url: "https://api.ipify.org/?format=json" },
  { label: "IPIP.NET", url: "https://myip.ipip.net/" },
  { label: "icanhazip", url: "https://ipv4.icanhazip.com/" },
  { label: "Amazon Check IP", url: "https://checkip.amazonaws.com/" },
  { label: "Cloudflare", url: "https://1.1.1.1/cdn-cgi/trace" },
  { label: "ident.me", url: "https://v4.ident.me/" },
];
export const ipv6Sources = [
  { label: "Claude AI（默认）", url: claudeIpEndpoint },
  { label: "ipify IPv6", url: "https://api6.ipify.org/" },
  { label: "icanhazip IPv6", url: "https://ipv6.icanhazip.com/" },
  { label: "Cloudflare IPv6", url: "https://[2606:4700:4700::1111]/cdn-cgi/trace" },
];

export const ipSourceUrlSchema = z
  .string()
  .trim()
  .min(1, "请填写 IP API 网址")
  .max(2048, "IP API 网址过长")
  .refine((value) => {
    try {
      const url = new URL(value);
      if (url.protocol !== "https:" || url.username || url.password || value.includes("#"))
        return false;
      const host = url.hostname.replace(/^\[|\]$/gu, "").replace(/\.$/u, "");
      if (z.ipv4().safeParse(host).success || z.ipv6().safeParse(host).success)
        return publicIpSchema.safeParse(host).success;
      return (
        /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/iu.test(host) &&
        !/\.(?:localhost|local|internal)$/iu.test(host)
      );
    } catch {
      return false;
    }
  }, "请使用公开 HTTPS API 网址，去掉账号、密码或锚点")
  .transform((value) => new URL(value).href);

export function parseIpResponse(body: string, ipv6 = false): string {
  const schema = exitIpSchema(ipv6);
  const family = ipv6 ? "IPv6" : "IPv4";
  const text = body.trim();
  const plain = schema.safeParse(text);
  if (plain.success) return plain.data;
  let candidates: unknown[] = [];
  if (text.startsWith("{")) {
    let value: unknown;
    try {
      value = JSON.parse(text);
    } catch {
      throw new Error(`${family} 接口返回无效 JSON`);
    }
    if (value && typeof value === "object" && !Array.isArray(value)) {
      const data = Reflect.get(value, "data");
      for (const object of [value, data])
        if (object && typeof object === "object" && !Array.isArray(object))
          for (const key of ["ip", "ipv4", "ipv6", "query", "ip_address", "ip_addr"])
            candidates.push(Reflect.get(object, key));
    }
  } else {
    candidates = [...text.matchAll(/^ip=([^\r\n]*)$/gmu)].map((match) => match[1]);
    const domestic = /^当前\s*IP\s*[：:]\s*(\d{1,3}(?:\.\d{1,3}){3})(?=\s|$|[，,])/u.exec(text);
    if (domestic) candidates.push(domestic[1]);
  }
  const ips = new Set<string>();
  for (const value of candidates) {
    const parsed = schema.safeParse(value);
    if (parsed.success) ips.add(parsed.data);
  }
  const [ip] = ips;
  if (ips.size === 1 && ip !== undefined) return ip;
  throw new Error(
    ips.size > 1
      ? `接口返回多个不同 ${family}，请选择只返回出口 IP 的 API`
      : `接口未返回有效公网 ${family}`,
  );
}
