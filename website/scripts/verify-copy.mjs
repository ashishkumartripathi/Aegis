/**
 * Rendered-copy probe for the marketing site.
 *
 * Loads the built `dist` over HTTP and reports what a visitor actually sees:
 * nav wordmark, release pills, download headline, every installer card, and any
 * console error. `tests/unit/test_product_consistency.py` compares this against
 * the canonical spec, so drift between the data files and the rendered page
 * fails CI instead of reaching the site.
 *
 * Usage: node scripts/verify-copy.mjs http://127.0.0.1:PORT
 * Chromium: PLAYWRIGHT_CHROMIUM for an explicit binary, otherwise Playwright's
 * own download is used (that is the CI path).
 */
import { chromium } from "playwright";

const url = process.argv[2];
if (!url) {
  console.error("usage: node verify-copy.mjs <url>");
  process.exit(2);
}

const executablePath = process.env.PLAYWRIGHT_CHROMIUM || undefined;
const browser = await chromium.launch(executablePath ? { executablePath } : {});
const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });

const consoleErrors = [];
page.on("console", (message) => {
  if (message.type() === "error") consoleErrors.push(message.text().slice(0, 300));
});
page.on("pageerror", (error) => consoleErrors.push(String(error).slice(0, 300)));

await page.goto(url, { waitUntil: "networkidle", timeout: 60000 });
await page.waitForTimeout(1500);

const report = await page.evaluate(() => {
  const flat = (value) => value?.replace(/\s+/g, " ").trim() ?? null;

  const header = document.querySelector("header");
  const navWordmark = header?.querySelector("a[aria-label] span span")?.innerText.trim() ?? null;
  const navLines = header ? header.innerText.split("\n").map((line) => line.trim()).filter(Boolean) : [];

  // Any pill that carries the release channel; the hero and the download
  // section both render one.
  const pills = [...document.querySelectorAll("span")]
    .map((span) => flat(span.innerText))
    .filter((value) => value && /STABLE|BETA|RC/i.test(value) && value.length < 48);

  const download = document.querySelector("#download");
  const cards = [...(download?.querySelectorAll("article") ?? [])].map((card) => {
    const link = card.querySelector("a");
    const sizeSpan = [...card.querySelectorAll("span")].find((span) => /MB|COMING SOON/i.test(span.innerText));
    return {
      os: flat(card.querySelector("h3")?.innerText),
      arch: flat(card.querySelector("p")?.innerText),
      size: flat(sizeSpan?.innerText),
      cta: flat(link?.innerText),
      href: link?.getAttribute("href") ?? null,
      hasDownloadAttr: link?.hasAttribute("download") ?? false,
      hasChecksumToggle: [...card.querySelectorAll("button")].some((button) => /sha-256/i.test(button.innerText)),
    };
  });

  return {
    navWordmark,
    navLines,
    pills,
    headline: flat(download?.querySelector("h2")?.innerText),
    intro: flat(download?.querySelector("p")?.innerText),
    cards,
    emptyAnchors: [...document.querySelectorAll('a[href="#"]')].length,
  };
});

await browser.close();
process.stdout.write(JSON.stringify({ ...report, consoleErrors, url }, null, 2));
