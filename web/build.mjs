import { cp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const webDir = dirname(fileURLToPath(import.meta.url));
const staticDir = join(webDir, 'static');
const require = createRequire(import.meta.url);
const xtermPkg = dirname(require.resolve('@xterm/xterm/package.json'));
const fitPkg = dirname(require.resolve('@xterm/addon-fit/package.json'));
const vendorDir = join(staticDir, 'vendor');
const fontsDir = join(staticDir, 'fonts');

await mkdir(vendorDir, { recursive: true });
await cp(join(xtermPkg, 'lib/xterm.js'), join(vendorDir, 'xterm.js'));
await cp(join(xtermPkg, 'css/xterm.css'), join(vendorDir, 'xterm.css'));
await cp(join(fitPkg, 'lib/addon-fit.js'), join(vendorDir, 'addon-fit.js'));
await cp(join(xtermPkg, 'LICENSE'), join(vendorDir, 'LICENSE-xterm.txt'));
await cp(join(fitPkg, 'LICENSE'), join(vendorDir, 'LICENSE-addon-fit.txt'));
await cp(join(webDir, 'src/fonts'), fontsDir, { recursive: true });

for (const asset of ['index.html', 'app.js', 'webauthn.js', 'e2ee.js', 'style.css', 'favicon.svg']) {
  const source = resolve(webDir, 'src', asset);
  const destination = join(staticDir, asset);
  await mkdir(dirname(destination), { recursive: true });
  await writeFile(destination, await readFile(source));
}

console.log(`Embedded frontend prepared in ${staticDir}`);
