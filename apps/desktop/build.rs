fn main() {
    println!("cargo:rerun-if-changed=../../assets/icons/app-icon.ico");

    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("../../assets/icons/app-icon.ico");
        res.set("ProductName", "NaiveProxy UoT");
        res.set("FileDescription", "NaiveProxy UoT Client");
        res.compile()
            .expect("failed to compile Windows icon resource");
    }
}
