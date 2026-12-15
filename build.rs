fn main() {
    println!("cargo:rerun-if-changed=assets/app.ico");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winres::WindowsResource::new();
        res.set_icon("assets/app.ico");
        res.set("ProductName", "Universal NFC Batch Studio");
        res.set("FileDescription", "Universal NFC Batch Studio Pro v1.2");
        res.set("CompanyName", "Intelizer Project");
        res.set("LegalCopyright", "Copyright (c) 2026 Intelizer Project");
        res.set("FileVersion", "1.2.0.0");
        res.set("ProductVersion", "1.2.0.0");
        if let Err(e) = res.compile() {
            eprintln!("cargo:warning=Gagal menyematkan resource Windows (.ico): {}", e);
        }
    }
}
