import { expect, it } from "vite-plus/test";

import { coreConfiguration } from "./egress-config.ts";

it("uses IPv6 for Xray targets while bootstrapping its IPv4 node separately", () => {
  const config = coreConfiguration(
    {
      engine: "xray",
      outbound: {
        protocol: "vless",
        settings: { vnext: [{ address: "node.example", port: 443 }] },
      },
    },
    18081,
    true,
  );
  expect(config).toMatchObject({
    dns: {
      queryStrategy: "UseIPv6",
      servers: [{ queryStrategy: "UseIPv4" }, "https://1.1.1.1/dns-query"],
    },
    outbounds: [
      { targetStrategy: "ForceIPv6", streamSettings: { sockopt: { domainStrategy: "ForceIPv4" } } },
      { protocol: "blackhole" },
    ],
    routing: {
      rules: [
        { ip: ["0.0.0.0/0"], outboundTag: "blocked" },
        { inboundTag: ["guard-http"], outboundTag: "fixed" },
      ],
    },
  });
});

it("keeps sing-box bootstrap on IPv4 and resolves business targets to IPv6", () => {
  const config = coreConfiguration(
    { engine: "sing-box", outbound: { type: "vless", server: "node.example", server_port: 443 } },
    18081,
    true,
  );
  expect(config).toMatchObject({
    dns: { strategy: "ipv6_only" },
    outbounds: [{ domain_resolver: { server: "bootstrap", strategy: "ipv4_only" } }],
    route: {
      rules: [
        { action: "resolve", strategy: "ipv6_only" },
        { ip_version: 4, action: "reject" },
      ],
    },
  });
});
