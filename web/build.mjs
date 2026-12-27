// Copies the third-party assets out of node_modules, where build.rs picks them up.
import { cp, mkdir } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const webDir = dirname(fileURLToPath(import.meta.url));
const vendorDir = join(webDir, 'vendor');
const require = createRequire(import.meta.url);
const xtermPkg = dirname(require.resolve('@xterm/xterm/package.json'));
const fitPkg = dirname(require.resolve('@xterm/addon-fit/package.json'));

await mkdir(vendorDir, { recursive: true });
await cp(join(xtermPkg, 'lib/xterm.js'), join(vendorDir, 'xterm.js'));
await cp(join(xtermPkg, 'css/xterm.css'), join(vendorDir, 'xterm.css'));
await cp(join(fitPkg, 'lib/addon-fit.js'), join(vendorDir, 'addon-fit.js'));
await cp(join(xtermPkg, 'LICENSE'), join(vendorDir, 'LICENSE-xterm.txt'));
await cp(join(fitPkg, 'LICENSE'), join(vendorDir, 'LICENSE-addon-fit.txt'));

console.log(`Third-party assets prepared in ${vendorDir}`);
