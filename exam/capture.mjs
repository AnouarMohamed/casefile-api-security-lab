import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { chromium } from 'playwright';

const examDir = dirname(fileURLToPath(import.meta.url));
const root = resolve(examDir, '..');
const output = join(root, 'reports', 'exam');
const browserPath = process.env.CHROMIUM_PATH || chromium.executablePath();

if (!existsSync(browserPath)) {
  execFileSync(join(examDir, 'node_modules', '.bin', 'playwright'), ['install', 'chromium'], {
    stdio: 'inherit',
  });
}

const browser = await chromium.launch({ headless: true, executablePath: browserPath });
const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });

await page.goto(pathToFileURL(join(output, 'report.html')).href);
const renderedGlyphPixels = await page.evaluate(() => {
  const canvas = document.createElement('canvas');
  canvas.width = 240;
  canvas.height = 50;
  const context = canvas.getContext('2d');
  context.font = '24px Arial';
  context.fillText('CASEFILE 25', 2, 32);
  const pixels = context.getImageData(0, 0, canvas.width, canvas.height).data;
  let visible = 0;
  for (let index = 3; index < pixels.length; index += 4) {
    if (pixels[index] > 0) visible += 1;
  }
  return visible;
});
if (renderedGlyphPixels < 100) {
  throw new Error('Chromium could not render text. Check FONTCONFIG_FILE and installed fonts.');
}
await page.screenshot({ path: join(output, 'report.png'), fullPage: true });

await page.goto('http://127.0.0.1:18081/docs', { waitUntil: 'domcontentloaded' });
await page.locator('.opblock').first().waitFor({ timeout: 20000 });
await page.screenshot({ path: join(output, 'openapi.png'), fullPage: true });
await browser.close();

const files = ['evidence.json', 'report.html', 'report.png', 'openapi.png',
  'bruno-before.json', 'bruno-after.json'];
const hashes = Object.fromEntries(files.map((name) => [name,
  createHash('sha256').update(readFileSync(join(output, name))).digest('hex')]));
writeFileSync(join(output, 'manifest.json'), JSON.stringify({
  generated_at: new Date().toISOString(),
  source_commit: execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim(),
  chromium: browser.version(),
  files: hashes,
}, null, 2) + '\n');
console.log(`Captured report and OpenAPI screenshots. Manifest: ${join(output, 'manifest.json')}`);
