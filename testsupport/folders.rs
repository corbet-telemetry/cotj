/// The folder goes when the thread of the test that made it ends: after a pass and after a
/// failed assertion. libtest joins a test's thread before the test process exits.
fn gone_with_the_test(dir: &std::path::Path) {
    struct Folders(std::cell::RefCell<Vec<std::path::PathBuf>>);
    impl Drop for Folders {
        fn drop(&mut self) {
            for dir in self.0.get_mut() {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }
    thread_local!(static FOLDERS: Folders = const { Folders(std::cell::RefCell::new(Vec::new())) });
    FOLDERS.with(|folders| folders.0.borrow_mut().push(dir.to_path_buf()));
}
