//! `sqlite-wasm-rs`'s bindings key, rekey and reject through `sqlite3_key` and `sqlite3_rekey`, with no `PRAGMA`.
use sqlite_wasm_rs as ffi;
use sqlite_wasm_rs::vfs::memvfs::MemVfsUtil;
use sqlite_wasm_rs::vfs::transfer::DbTransfer;
use std::ffi::CString;
use wasm_bindgen_test::wasm_bindgen_test;

const OLD: &[u8] = b"correct horse battery staple";
const NEW: &[u8] = b"a different passphrase";

struct Db(*mut ffi::sqlite3);

impl Db {
    fn open(name: &str) -> Self {
        let name = CString::new(name).unwrap();
        let mut db = std::ptr::null_mut();
        let flags = ffi::SQLITE_OPEN_READWRITE | ffi::SQLITE_OPEN_CREATE;
        let rc =
            unsafe { ffi::sqlite3_open_v2(name.as_ptr(), &raw mut db, flags, std::ptr::null()) };
        assert_eq!(rc, ffi::SQLITE_OK);
        Self(db)
    }

    fn key(&self, key: &[u8]) {
        let rc = unsafe { ffi::sqlite3_key(self.0, key.as_ptr().cast(), c_len(key)) };
        assert_eq!(rc, ffi::SQLITE_OK);
    }

    fn rekey(&self, key: &[u8]) {
        let rc = unsafe { ffi::sqlite3_rekey(self.0, key.as_ptr().cast(), c_len(key)) };
        assert_eq!(rc, ffi::SQLITE_OK);
    }

    fn assert_secret(&self) {
        // SAFETY: `self` keeps the live handle valid until the non-owning connection is dropped, and both crates
        // bind the same opaque `sqlite3` of the one linked library.
        let db = unsafe { rusqlite::Connection::from_handle(self.0.cast()) }.unwrap();
        db.query_row("SELECT v FROM t", [], |row| {
            assert_eq!(
                row.get_ref(0)?,
                rusqlite::types::ValueRef::Text(b"bindings-secret")
            );
            Ok(())
        })
        .unwrap();
    }

    fn exec(&self, sql: &str) -> i32 {
        let sql = CString::new(sql).unwrap();
        unsafe {
            ffi::sqlite3_exec(
                self.0,
                sql.as_ptr(),
                None,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        }
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        unsafe { ffi::sqlite3_close(self.0) };
    }
}

fn c_len(key: &[u8]) -> i32 {
    i32::try_from(key.len()).unwrap()
}

#[wasm_bindgen_test]
fn bindings_key_and_rekey_the_sources() {
    assert_eq!(unsafe { ffi::sqlite3_initialize() }, ffi::SQLITE_OK);
    let util = unsafe { MemVfsUtil::get() }.unwrap();
    {
        let db = Db::open("bindings.db");
        db.key(OLD);
        let rc = db.exec("CREATE TABLE t(v TEXT); INSERT INTO t VALUES ('bindings-secret')");
        assert_eq!(rc, ffi::SQLITE_OK);
    }
    let bytes = util.export_db("bindings.db").unwrap();
    assert!(!bytes.starts_with(b"SQLite format 3"));
    assert!(!bytes.windows(15).any(|w| w == b"bindings-secret"));
    util.import_db_unchecked("bindings-check.db", &bytes)
        .unwrap();
    {
        let db = Db::open("bindings-check.db");
        db.key(OLD);
        db.assert_secret();
        db.rekey(NEW);
    }
    let old = Db::open("bindings-check.db");
    old.key(OLD);
    assert_eq!(
        old.exec("SELECT count(*) FROM sqlite_schema"),
        ffi::SQLITE_NOTADB
    );
    let new = Db::open("bindings-check.db");
    new.key(NEW);
    new.assert_secret();
}
