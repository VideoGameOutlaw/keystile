// Browser check of web/ with Playwright at 375 and 1280 px.
// Usage: node tools/page-check.cjs [SCREENSHOT_DIR]
// Needs the `playwright` package (1.65.0) resolvable by Node, e.g. through NODE_PATH.
const http = require("http");
const fs = require("fs");
const path = require("path");
const { chromium } = require("playwright");

const WEB = path.join(__dirname, "..", "web");
const SHOTS = process.argv[2] || null;
const TYPES = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".json": "application/json" };

function check(condition, message) {
  if (!condition) throw new Error(message);
}

(async () => {
  const server = http.createServer((req, res) => {
    const name = req.url === "/" ? "index.html" : path.basename(req.url.split("?")[0]);
    const file = path.join(WEB, name);
    if (!fs.existsSync(file)) { res.writeHead(404); res.end(); return; }
    res.writeHead(200, { "content-type": TYPES[path.extname(file)] || "application/octet-stream" });
    res.end(fs.readFileSync(file));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const url = `http://127.0.0.1:${server.address().port}/`;
  const browser = await chromium.launch({ args: ["--use-angle=swiftshader", "--enable-unsafe-swiftshader"] });
  const data = JSON.parse(fs.readFileSync(path.join(WEB, "data.json"), "utf8"));
  let checks = 0;
  try {
    for (const width of [375, 1280]) {
      for (const verdana of [false, true]) {
        const page = await browser.newPage({ viewport: { width, height: 900 } });
        const errors = [];
        page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
        page.on("pageerror", (e) => errors.push(String(e)));
        await page.goto(url);
        if (verdana) {
          await page.addStyleTag({ content: ":root{--font:Verdana,sans-serif;--mono:Verdana,sans-serif}" });
          await page.evaluate(() => window.dispatchEvent(new Event("resize")));
        }
        const tabs = page.getByRole("tab");
        check(await tabs.count() === data.examples.length, "one tab per example");
        for (let i = 0; i < data.examples.length; i += 1) {
          const example = data.examples[i];
          await page.getByRole("tab", { name: example.title, exact: true }).click();
          check(await page.getByRole("heading", { name: example.title, exact: true }).isVisible(), "heading shown");
          const canvas = page.getByRole("img", { name: /Certification path/ });
          const label = await canvas.getAttribute("aria-label");
          check(label.includes(example.policy_tree ? "depth 0 anyPolicy" : "tree is empty"), "canvas label describes the tree");
          // The canvas must hold real drawing: count distinct colours and inked pixels.
          const stats = await canvas.evaluate((el) => {
            const d = el.getContext("2d").getImageData(0, 0, el.width, el.height).data;
            const colours = new Set();
            let inked = 0;
            for (let p = 0; p < d.length; p += 4) {
              if (d[p + 3] > 0) { inked += 1; colours.add((d[p] << 16) | (d[p + 1] << 8) | d[p + 2]); }
            }
            return { inked, colours: colours.size, w: el.width, h: el.height };
          });
          check(stats.inked > 3000 && stats.colours > 20, `canvas is drawn (${JSON.stringify(stats)})`);
          const rows = page.getByRole("table", { name: "Validation state after each certificate" }).getByRole("row");
          check(await rows.count() === example.path.length + 1, "one state row per certificate");
          const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
          check(overflow <= 0, `no sideways overflow at ${width}px (${overflow})`);
          const picker = page.getByRole("combobox", { name: "Certificate" });
          await picker.selectOption("0");
          const detail = await page.locator("#detail").innerText();
          check(detail.includes(example.path[0].sha256), "details show the selected certificate");
          const box = await picker.boundingBox();
          check(box.x >= 0 && box.x + box.width <= width, "certificate picker stays inside the viewport");
          checks += 1;
          if (SHOTS && !verdana || SHOTS && i === 0) {
            fs.mkdirSync(SHOTS, { recursive: true });
            await page.screenshot({ path: path.join(SHOTS, `${width}${verdana ? "-verdana" : ""}-${example.id}.png`), fullPage: true });
          }
        }
        // Clicking a certificate box on the canvas selects it.
        const canvas = page.getByRole("img", { name: /Certification path/ });
        await canvas.click({ position: { x: 60, y: 60 } });
        check(await page.getByRole("combobox", { name: "Certificate" }).inputValue() === "0", "canvas click selects the anchor");
        check(errors.length === 0, "console errors: " + errors.join(" | "));
        await page.close();
      }
    }
  } finally {
    await browser.close();
    server.close();
  }
  console.log(`page check passed: ${checks} example views at 375 and 1280 px, with and without Verdana`);
})().catch((error) => { console.error(error); process.exit(1); });
