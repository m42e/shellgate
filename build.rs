use std::{env, fs, path::Path};

const SOURCES: &[&str] = &[
    "index.html",
    "favicon.svg",
    "app.js",
    "webauthn.js",
    "e2ee.js",
    "style.css",
    "fonts/HackNerdFontMono-Regular.ttf",
    "fonts/HackNerdFontMono-Bold.ttf",
    "fonts/LICENSE.md",
    "fonts/README.md",
];

/// Copied out of the npm packages by `web/build.mjs`.
const VENDORED: &[&str] = &[
    "xterm.js",
    "xterm.css",
    "addon-fit.js",
    "LICENSE-xterm.txt",
    "LICENSE-addon-fit.txt",
];

fn main() {
    let output = Path::new(&env::var_os("OUT_DIR").expect("OUT_DIR missing")).join("static");
    copy_assets(Path::new("web/src"), &output, SOURCES);
    copy_assets(Path::new("web/vendor"), &output.join("vendor"), VENDORED);
}

fn copy_assets(source: &Path, output: &Path, assets: &[&str]) {
    println!("cargo:rerun-if-changed={}", source.display());
    for asset in assets {
        let from = source.join(asset);
        if !from.is_file() {
            panic!(
                "missing frontend asset {}; run `npm --prefix web ci && npm --prefix web run build` first",
                from.display()
            );
        }
        let to = output.join(asset);
        fs::create_dir_all(to.parent().unwrap_or(output)).expect("create asset subdirectory");
        fs::copy(from, to).expect("copy embedded frontend asset");
    }
}
