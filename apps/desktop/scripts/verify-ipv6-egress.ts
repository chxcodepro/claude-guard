import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdir, mkdtemp, rm } from "node:fs/promises";
import { createServer, request } from "node:http";
import { createConnection, createServer as createNetServer, isIP } from "node:net";
import type { Socket } from "node:net";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";

import { coreConfiguration } from "../src/main/egress-config.ts";
import type { NodeSnapshot } from "../src/main/egress-config.ts";
import { acceptHttpProxy } from "../src/main/http-proxy.ts";
import { openTunnel } from "../src/main/proxy-tunnel.ts";

const root = path.resolve(import.meta.dirname, "../../.."),
  cache = path.join(root, ".cache/ipv6-verification");
await mkdir(cache, { recursive: true });
const temporary = await mkdtemp(path.join(cache, "run-"));
const engines: NodeSnapshot["engine"][] = ["xray", "sing-box", "mihomo"];
const sockets = new Set<Socket>();
const forwarded: string[] = [];
// This HTTP proxy represents the external provider. Real cores resolve through its TLS tunnel to
// Cloudflare DoH; business responses identify the destination the core actually sent to the provider.
const provider = createServer();
provider.on("connect", (req, socket) => {
  const target = req.url ?? "";
  if (target === "1.1.1.1:443") {
    const upstream = createConnection({ host: "1.1.1.1", port: 443, family: 4 });
    sockets.add(upstream);
    upstream.on("error", () => socket.destroy());
    socket.on("error", () => upstream.destroy());
    socket.on("close", () => upstream.destroy());
    upstream.once("connect", () => {
      socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      socket.pipe(upstream).pipe(socket);
    });
    return;
  }
  forwarded.push(target);
  socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
  let received = "";
  socket.on("data", (chunk) => {
    received += chunk.toString();
    if (received.includes("\r\n\r\n")) {
      const body = "verified-provider";
      socket.end(
        `HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n${body}`,
      );
    }
  });
});
provider.on("connection", (socket) => {
  sockets.add(socket);
  socket.on("error", () => socket.destroy());
  socket.on("close", () => sockets.delete(socket));
});
provider.listen(0, "127.0.0.1");
await once(provider, "listening");
const bound = provider.address();
assert(bound && typeof bound !== "string");
const providerPort = bound.port;

async function fetchThrough(port: number, host: string) {
  return new Promise<string>((resolve, reject) => {
    const req = request(
      {
        host: "127.0.0.1",
        port,
        path: `http://${host}/verification`,
        headers: { Host: host },
        agent: false,
      },
      (res) => {
        let body = "";
        res.on("data", (data) => (body += data.toString()));
        res.on("end", () => resolve(body));
        res.on("error", reject);
      },
    );
    req.on("error", reject);
    req.setTimeout(12000, () => req.destroy(new Error("Core request timed out")));
    req.end();
  });
}

try {
  for (const [index, engine] of engines.entries()) {
    const binary = process.argv[index + 2];
    assert(binary, "Pass Xray, sing-box and Mihomo executable paths in that order");
    for (const ipv6 of [false, true]) {
      const directory = path.join(temporary, engine + (ipv6 ? "-v6" : "-v4"));
      await mkdir(directory);
      const reservation = createServer();
      reservation.listen(0, "127.0.0.1");
      await once(reservation, "listening");
      const address = reservation.address();
      assert(address && typeof address !== "string");
      const port = address.port;
      await new Promise<void>((resolve) => reservation.close(() => resolve()));
      const dnsReservation = createServer();
      dnsReservation.listen(0, "127.0.0.1");
      await once(dnsReservation, "listening");
      const dnsBound = dnsReservation.address();
      assert(dnsBound && typeof dnsBound !== "string");
      const dnsPort = dnsBound.port;
      await new Promise<void>((resolve) => dnsReservation.close(() => resolve()));
      const gateway = createNetServer((client) =>
        acceptHttpProxy(client, {
          sockets,
          allowed: () => true,
          connect: (target) =>
            openTunnel(
              {
                protocol: "http",
                host: "127.0.0.1",
                port,
                ...(engine === "mihomo" ? { dns: { port: dnsPort, ipv6 } } : {}),
              },
              target,
            ),
        }),
      );
      gateway.listen(0, "127.0.0.1");
      await once(gateway, "listening");
      const gatewayBound = gateway.address();
      assert(gatewayBound && typeof gatewayBound !== "string");
      const gatewayPort = gatewayBound.port;
      const node: NodeSnapshot = {
        engine,
        outbound:
          engine === "xray"
            ? {
                protocol: "http",
                settings: { servers: [{ address: "127.0.0.1", port: providerPort }] },
              }
            : engine === "mihomo"
              ? { type: "http", server: "127.0.0.1", port: providerPort }
              : { type: "http", server: "127.0.0.1", server_port: providerPort },
      };
      const args =
        engine === "xray"
          ? ["run", "-config", "stdin:"]
          : engine === "sing-box"
            ? ["run", "-c", "stdin"]
            : ["-f", "-", "-d", directory];
      const child = spawn(path.resolve(binary), args, {
        windowsHide: true,
        cwd: directory,
        stdio: ["pipe", "pipe", "pipe"],
      });
      const exited = once(child, "exit");
      let output = "";
      child.stdout.on("data", (data) => (output += data.toString()));
      child.stderr.on("data", (data) => (output += data.toString()));
      child.stdin.on("error", () => undefined);
      child.stdin.end(JSON.stringify(coreConfiguration(node, port, ipv6, dnsPort)));
      try {
        let ready = false;
        for (let attempt = 0; attempt < 80 && child.exitCode === null; attempt++) {
          ready = await new Promise<boolean>((resolve) => {
            const socket = createConnection({ host: "127.0.0.1", port });
            socket.once("connect", () => {
              socket.destroy();
              resolve(true);
            });
            socket.once("error", () => resolve(false));
          });
          if (ready) break;
          await delay(50);
        }
        assert(ready, `${engine} did not start: ${output}`);
        forwarded.length = 0;
        const literal = ipv6 ? "[2606:4700:4700::1111]" : "8.8.8.8";
        assert.equal(await fetchThrough(gatewayPort, literal), "verified-provider");
        assert.equal(forwarded.length, 1);
        assert.equal(forwarded[0], literal + ":80");
        forwarded.length = 0;
        assert.equal(await fetchThrough(gatewayPort, "one.one.one.one"), "verified-provider");
        assert.equal(forwarded.length, 1);
        const remote = new URL("http://" + forwarded[0]).hostname.replace(/^\[|\]$/gu, "");
        assert.equal(
          isIP(remote),
          ipv6 ? 6 : 4,
          `${engine} forwarded an unresolved or wrong-family target`,
        );
        forwarded.length = 0;
        try {
          await fetchThrough(gatewayPort, ipv6 ? "8.8.8.8" : "[2606:4700:4700::1111]");
        } catch {
          /* Connection refusal is the required result. */
        }
        assert.equal(forwarded.length, 0, "The other address family reached the provider");
        console.log(
          `PASS ${engine}: IPv4 provider transport, ${ipv6 ? "IPv6" : "IPv4"} literal and DNS targets, other family blocked`,
        );
      } finally {
        for (const socket of sockets) socket.destroy();
        await new Promise<void>((resolve) => gateway.close(() => resolve()));
        child.kill();
        await exited;
      }
    }
  }
} finally {
  for (const socket of sockets) socket.destroy();
  await new Promise<void>((resolve) => provider.close(() => resolve()));
  assert.equal(path.dirname(temporary), cache);
  await rm(temporary, { recursive: true, force: true });
}
