fn main() {
    println!("cargo:rerun-if-changed=../../assets/bundle/terratty.ico");
    println!("cargo:rerun-if-changed=../../assets/icons/terratty-logo-128.png");

    #[cfg(target_os = "windows")]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("../../assets/bundle/terratty.ico");
        res.set("ProductName", "TerraTTY");
        res.set(
            "FileDescription",
            "TerraTTY - Native Rust GPU SSH, SFTP and Terminal Workspace",
        );
        if let Err(err) = res.compile() {
            println!("cargo:warning=failed to embed Windows icon resource: {err}");
        }
    }
}
