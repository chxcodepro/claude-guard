import { EventEmitter } from "node:events";
import { setTimeout as delay } from "node:timers/promises";

import { session } from "electron";
import type { Session } from "electron";

import {
  ipAttempts,
  ipAttemptTimeoutMs,
  ipProbeTimeoutMs,
  ipRetryDelayMs,
  ipSourceUrlSchema,
  parseIpResponse,
} from "@ip-guard/electron";

type ProbeStep = {
  label: string;
  status: string;
  detail: string;
} & ({ step: "attempt"; attempt: number } | { step: "dns" | "ip" | "reconnect" });
export type ProbeProgress = ProbeStep & { sourceUrl: string; ipv6: boolean };
export interface ClaudeIPResult {
  sourceUrl: string;
  ipv6: boolean;
  ip: string;
  error: string;
  checkedAt: string;
  adapter: string;
  status: number;
  ms: number;
}
async function bounded<T>(work: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) void work.catch(() => undefined);
  signal.throwIfAborted();
  let cancel: (() => void) | undefined;
  const aborted = new Promise<never>((_resolve, reject) => {
    cancel = () => reject(new Error("公网 IP 检测超时或已取消"));
    signal.addEventListener("abort", cancel, { once: true });
  });
  try {
    return await Promise.race([work, aborted]);
  } finally {
    if (cancel) signal.removeEventListener("abort", cancel);
  }
}
export class ClaudeIP extends EventEmitter<{
  update: [ClaudeIPResult];
  progress: [ProbeProgress];
}> {
  private readonly partition: string;
  constructor(partition = "ip-guard-ipv4") {
    super();
    this.partition = partition;
  }
  private readonly results = new Map<string, ClaudeIPResult>();
  private readonly progressBySource = new Map<string, ProbeProgress[]>();
  private readonly pending = new Map<string, Promise<ClaudeIPResult>>();
  private abort = new AbortController();
  private readonly transports = new Map<string, Session>();
  private route = new AbortController();
  private proxy: string | null | undefined = null;
  private proxyError = "固定出口暂不可用";
  fixedProxyUnavailable(message: string) {
    this.proxy = undefined;
    this.proxyError = message;
    this.route.abort();
    this.route = new AbortController();
  }
  private selectingProxy: Promise<void> = Promise.resolve();
  private selectProxy(proxy: string | null): Promise<void> {
    const selected = this.selectingProxy.then(() => this.applyProxy(proxy));
    this.selectingProxy = selected.catch(() => undefined);
    return selected;
  }
  private async applyProxy(proxy: string | null) {
    if (this.proxy === proxy) return;
    this.route.abort();
    this.route = new AbortController();
    await Promise.all(this.pending.values());
    this.proxy = proxy;
    for (const transport of this.transports.values())
      await transport.setProxy(
        proxy === null
          ? { mode: "system" }
          : { mode: "fixed_servers", proxyRules: proxy, proxyBypassRules: "<-loopback>" },
      );
  }
  useFixedProxy(proxy: string) {
    return this.selectProxy(proxy);
  }
  useSystemProxy() {
    return this.selectProxy(null);
  }
  invalidate() {
    this.route.abort();
    this.route = new AbortController();
  }
  latest(sourceUrl: string, ipv6 = false) {
    return this.results.get(`${ipv6}|${sourceUrl}`);
  }
  steps(sourceUrl: string, ipv6 = false) {
    return this.progressBySource.get(`${ipv6}|${sourceUrl}`) ?? [];
  }
  private progress(sourceUrl: string, ipv6: boolean, value: ProbeStep) {
    const steps = this.steps(sourceUrl, ipv6);
    const progress = { ...value, sourceUrl, ipv6 };
    const index = steps.findIndex((step) => step.step === value.step);
    if (index < 0) steps.push(progress);
    else steps[index] = progress;
    this.emit("progress", progress);
  }
  check(input: string, ipv6 = false): Promise<ClaudeIPResult> {
    const sourceUrl = ipSourceUrlSchema.parse(input);
    const key = `${ipv6}|${sourceUrl}`;
    const existing = this.pending.get(key);
    if (existing) return existing;
    this.progressBySource.set(key, []);
    const pending = this.read(sourceUrl, ipv6)
      .then((result) => {
        this.results.set(key, result);
        this.emit("update", result);
        return result;
      })
      .finally(() => {
        this.pending.delete(key);
      });
    this.pending.set(key, pending);
    return pending;
  }
  stop() {
    this.abort.abort();
  }
  private async read(sourceUrl: string, ipv6: boolean): Promise<ClaudeIPResult> {
    const family = ipv6 ? "IPv6" : "IPv4";
    const started = performance.now();
    const progress = (value: ProbeStep) => this.progress(sourceUrl, ipv6, value);
    const hostname = new URL(sourceUrl).hostname;
    const lifetime = AbortSignal.any([
      this.abort.signal,
      this.route.signal,
      AbortSignal.timeout(ipProbeTimeoutMs - 1000),
    ]);
    let status = 0,
      adapter = "",
      retries = 0;
    try {
      let transport = this.transports.get(`${ipv6}|${sourceUrl}`);
      const fresh = !transport;
      if (!transport) {
        transport = session.fromPartition(`${this.partition}-${this.transports.size}`, {
          cache: false,
        });
        this.transports.set(`${ipv6}|${sourceUrl}`, transport);
      }
      if (fresh && typeof this.proxy === "string")
        await bounded(
          transport.setProxy({
            mode: "fixed_servers",
            proxyRules: this.proxy,
            proxyBypassRules: "<-loopback>",
          }),
          lifetime,
        );
      while (true) {
        const attempt = new AbortController();
        const signal = AbortSignal.any([lifetime, attempt.signal]);
        const timer = setTimeout(() => attempt.abort(), ipAttemptTimeoutMs);
        try {
          signal.throwIfAborted();
          progress({
            step: "attempt",
            label: `${family} 检测`,
            status: "running",
            detail: `第 ${retries + 1}/${ipAttempts} 次`,
            attempt: retries + 1,
          });
          if (this.proxy === undefined) throw new Error(this.proxyError);
          status = 0;
          await bounded(transport.closeAllConnections(), signal);
          if (retries) {
            await bounded(transport.clearHostResolverCache(), signal);
            await bounded(transport.forceReloadProxyConfig(), signal);
          }
          progress({ step: "dns", label: "DNS 解析", status: "running", detail: hostname });
          const proxy = await bounded(transport.resolveProxy(sourceUrl), signal);
          adapter = this.proxy ? "受控代理通道" : proxy === "DIRECT" ? "系统直连" : "系统代理";
          if (proxy !== "DIRECT")
            progress({
              step: "dns",
              label: "DNS 解析",
              status: "info",
              detail: "由系统代理解析",
            });
          else {
            try {
              const host = await bounded(
                transport.resolveHost(hostname, { queryType: ipv6 ? "AAAA" : "A" }),
                signal,
              );
              progress({
                step: "dns",
                label: "DNS 解析",
                status: "ok",
                detail: host.endpoints[0]?.address ?? "系统解析",
              });
            } catch (error) {
              signal.throwIfAborted();
              progress({
                step: "dns",
                label: "DNS 解析",
                status: "unknown",
                detail: error instanceof Error ? error.message : "未取得解析信息",
              });
            }
          }
          progress({
            step: "ip",
            label: `公网 ${family}`,
            status: "running",
            detail: adapter,
          });
          const response = await bounded(
            transport.fetch(sourceUrl, {
              signal,
              cache: "no-store",
              redirect: "manual",
              bypassCustomProtocolHandlers: true,
            }),
            signal,
          );
          status = response.status;
          if (status !== 200) throw new Error(`${family} 接口返回 HTTP ${status}`);
          const reader = response.body?.getReader();
          if (!reader) throw new Error(`${family} 接口响应为空`);
          const decoder = new TextDecoder();
          let body = "",
            bytes = 0;
          try {
            while (true) {
              const chunk = await bounded(reader.read(), signal);
              if (chunk.done) break;
              bytes += chunk.value.byteLength;
              if (bytes > 32768) throw new Error(`${family} 接口响应超过 32 KB`);
              body += decoder.decode(chunk.value, { stream: true });
            }
            body += decoder.decode();
          } finally {
            void reader.cancel().catch(() => undefined);
          }
          const ip = parseIpResponse(body, ipv6);
          if (retries)
            progress({
              step: "reconnect",
              label: "代理/网络",
              status: "ok",
              detail: "连接已恢复",
            });
          progress({ step: "ip", label: `公网 ${family}`, status: "ok", detail: ip });
          return {
            sourceUrl,
            ipv6,
            ip,
            error: "",
            checkedAt: new Date().toISOString(),
            adapter,
            status,
            ms: Math.round(performance.now() - started),
          };
        } catch (error) {
          if (lifetime.aborted) throw error;
          const detail = attempt.signal.aborted
            ? "单次检测超时（4.5 秒）"
            : error instanceof Error
              ? error.message
              : `未取得公网 ${family}`;
          if (retries === ipAttempts - 1)
            throw new Error(`${ipAttempts} 次检测均未取得公网 ${family} · ${detail}`);
          retries++;
          progress({
            step: "reconnect",
            label: `${family} 重试`,
            status: "running",
            detail: `第 ${retries + 1}/${ipAttempts} 次 · 上次未取得公网 ${family}`,
          });
          clearTimeout(timer);
          attempt.abort();
          await delay(ipRetryDelayMs, undefined, { signal: lifetime });
        } finally {
          clearTimeout(timer);
          attempt.abort();
        }
      }
    } catch (error) {
      if (retries && !this.abort.signal.aborted)
        progress({
          step: "reconnect",
          label: "代理/网络",
          status: "error",
          detail: "检测暂不可用",
        });
      const detail = this.abort.signal.aborted
        ? `公网 ${family} 检测已取消`
        : this.proxy === undefined
          ? this.proxyError
          : lifetime.aborted
            ? `三次 ${family} 检测等待超时，请确认代理/网络已连接后重试`
            : error instanceof Error
              ? error.message
              : `公网 ${family} 检测失败`;
      return {
        sourceUrl,
        ipv6,
        ip: "",
        error: detail,
        checkedAt: new Date().toISOString(),
        adapter,
        status,
        ms: Math.round(performance.now() - started),
      };
    }
  }
}
