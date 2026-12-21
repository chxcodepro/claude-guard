import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";

const visit = async (page: Page, path: string) => {
  await page.goto(path, { waitUntil: "networkidle" });
};

test("the home page shows the IPv4 guard setup", async ({ page }) => {
  await visit(page, "/");

  await expect(page.getByRole("heading", { name: "防护总览", exact: true })).toBeVisible();
  await expect(page.getByLabel("允许的公网 IPv4")).toBeVisible();
  await expect(page.getByRole("button", { name: "锁定", exact: true })).toBeDisabled();
  await expect(page.getByText("还没有添加程序")).toBeVisible();
});

test("masked addresses can be edited and cleared without revealing other IPs", async ({ page }) => {
  await visit(page, "/");
  const addresses = page.getByLabel("允许的公网 IPv4");
  const show = page.getByRole("button", { name: "显示 IP 地址" });
  await show.click();
  await addresses.fill("8.8.8.8\n1.1.1.1");
  await page.getByRole("button", { name: "隐藏 IP 地址" }).click();
  await expect(addresses).toHaveValue("8.8.•••.•••\n1.1.•••.•••");

  await addresses.click();
  await expect(addresses).toBeEditable();
  await expect(addresses).toHaveValue("8.8.8.8\n1.1.1.1");
  await expect(show).toHaveAttribute("aria-pressed", "false");
  await addresses.fill("1.1.1.2");
  await addresses.press("Tab");
  await expect(addresses).toHaveValue("1.1.•••.•••");
  await page.getByRole("button", { name: "编辑地址" }).click();
  await expect(addresses).toBeFocused();
  await expect(addresses).toHaveValue("1.1.1.2");
  const clear = page.getByRole("button", { name: "清空地址" });
  await clear.click();
  await expect(addresses).toHaveValue("");
  await expect(clear).toBeDisabled();
  await show.click();
  await expect(addresses).toHaveValue("");
});

test("the check interval only displays whole seconds from 1 to 60 while editing", async ({
  page,
}) => {
  await visit(page, "/");
  const interval = page.getByLabel("检测间隔");
  await interval.clear();
  await expect(interval).toHaveValue("", { timeout: 2000 });
  await interval.press("0");
  await expect(interval).toHaveValue("");
  await interval.pressSequentially("10");
  await expect(interval).toHaveValue("10");
  await interval.press("Home");
  await interval.press("0");
  await expect(interval).toHaveValue("10");
  await interval.fill("0012");
  await expect(interval).toHaveValue("12");
  for (const invalid of ["61", "-1", "1.5", "1e1"]) {
    await interval.fill(invalid);
    await expect(interval).toHaveValue("12");
  }
  await interval.fill("1");
  await expect(interval).toHaveValue("1");
  await interval.fill("60");
  await interval.press("Tab");
  await expect(interval).toHaveValue("60");
});

test("the dark theme survives a reload", async ({ page }) => {
  await visit(page, "/");

  await page.getByRole("button", { name: "深色", exact: true }).click();
  await expect(page.locator("html")).toHaveClass(/\bdark\b/u);

  await page.reload({ waitUntil: "networkidle" });
  await expect(page.locator("html")).toHaveClass(/\bdark\b/u);
});

test("IPv6 proxy exit mode is opt-in and exposes matching address sources", async ({
  page,
}, testInfo) => {
  await page.setViewportSize({ width: 420, height: 840 });
  await visit(page, "/");
  const mode = page.getByRole("switch", { name: "使用代理 IPv6 出口" });
  await expect(mode).not.toBeChecked();
  await mode.click();
  await expect(mode).toBeChecked();
  await expect(page.getByLabel("允许的公网 IPv6")).toBeVisible();
  await page.getByLabel("IPv6 校验来源").selectOption("https://api6.ipify.org/");
  await expect(page.getByRole("button", { name: "获取当前 IPv6" })).toBeVisible();
  await page.screenshot({ path: testInfo.outputPath("ipv6-narrow.png"), fullPage: true });
  await mode.click();
  await expect(page.getByLabel("允许的公网 IPv4")).toBeVisible();
  await expect(page.getByLabel("IPv4 校验来源")).toHaveValue("https://claude.ai/cdn-cgi/trace");
  await page.reload({ waitUntil: "networkidle" });
  await expect(mode).not.toBeChecked();
});
