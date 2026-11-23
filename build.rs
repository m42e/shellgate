use std::{env, fs, path::Path};

const ASSETS: &[&str] = &[
    "index.html",
    "favicon.svg",
    "app.js",
    "webauthn.js",
    "e2ee.js",
    "style.css",
    "vendor/xterm.js",
    "vendor/xterm.css",
    "vendor/addon-fit.js",
    "vendor/LICENSE-xterm.txt",
    "vendor/LICENSE-addon-fit.txt",
    "fonts/HackNerdFontMono-Regular.ttf",
    "fonts/HackNerdFontMono-Bold.ttf",
    "fonts/LICENSE.md",
    "fonts/README.md",
];

fn main() {
    println!("cargo:rerun-if-changed=web/static");
    let source = Path::new("web/static");
    let output = Path::new(&env::var_os("OUT_DIR").expect("OUT_DIR missing")).join("static");
    fs::create_dir_all(output.join("vendor")).expect("create embedded asset directory");
    fs::create_dir_all(output.join("fonts")).expect("create embedded font directory");

    for asset in ASSETS {
        let from = source.join(asset);
        let to = output.join(asset);
        if !from.is_file() {
            panic!(
                "missing frontend asset {}; run `npm --prefix web install && npm --prefix web run build` first",
                from.display()
            );
        }
        if let Some(parent) = to.parent() {
            fs::create_dir_all(parent).expect("create asset subdirectory");
        }
        fs::copy(from, to).expect("copy embedded frontend asset");
    }
}
