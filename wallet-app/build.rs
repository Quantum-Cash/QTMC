//! Gives the Windows program its icon and file details.

fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winresource::WindowsResource::new();
    res.set_icon("assets/icon.ico")
        .set("ProductName", "QTMC Wallet")
        .set("FileDescription", "QTMC Wallet")
        .set("CompanyName", "QuantumCash Developers")
        .set("LegalCopyright", "QuantumCash Developers, Apache-2.0")
        .set("OriginalFilename", "QTMC-Wallet.exe");
    if let Err(e) = res.compile() {
        println!("cargo:warning=no icon or file details: {e}");
    }
}
