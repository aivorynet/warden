use super::*;
use proptest::prelude::*;
use std::collections::BTreeSet;
use warden_core::{ItemKind, McpPolicy, ProviderKind, ProviderRef, RotationPolicy};

fn fast() -> KdfParams {
    KdfParams::new(8, 1, 1)
}

fn item_with(id: ItemId, name: &str) -> Item {
    Item {
        id,
        name: name.into(),
        slug: "slug".into(),
        kind: ItemKind::Admin,
        provider: ProviderRef {
            kind: ProviderKind::Manual,
            config: serde_json::Value::Null,
        },
        provider_token_id: None,
        expires_at: None,
        created_at: Utc::now(),
        rotated_at: None,
        policy: RotationPolicy::default(),
        sinks: Vec::new(),
        mcp: McpPolicy::default(),
        rotator_device: DeviceId::new(),
        tags: Vec::new(),
        sink_status: Vec::new(),
    }
}

fn secrets(v: &str) -> BTreeMap<String, SecretValue> {
    BTreeMap::from([("token".to_owned(), SecretValue::new(v))])
}

struct Env {
    _t: tempfile::TempDir,
    dir: PathBuf,
    local: PathBuf,
}

fn env() -> Env {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("vault");
    let local = t.path().join("local");
    Env { _t: t, dir, local }
}

fn create(e: &Env) -> (Vault, SecretKey) {
    Vault::create_with_params(&e.dir, "pw", None, "laptop", &e.local, fast()).unwrap()
}

fn op_files(dir: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    if !dir.join("ops").is_dir() {
        return v;
    }
    for (_, d) in list_dir(&dir.join("ops")).unwrap() {
        for (_, f) in list_dir(&d).unwrap() {
            v.push(f);
        }
    }
    v.sort();
    v
}

#[test]
fn roundtrip_create_put_reopen_get() {
    let e = env();
    let (mut v, sk) = create(&e);
    let id = ItemId::new();
    v.put(item_with(id, "gitlab"), secrets("glpat-synthetic"))
        .unwrap();
    let key = v.export_vault_key();
    drop(v);
    let v2 = Vault::open(&e.dir, "pw", &sk, &e.local).unwrap();
    assert_eq!(v2.get(&id).unwrap().name, "gitlab");
    assert_eq!(v2.secret(&id, "token").unwrap().expose(), "glpat-synthetic");
    assert!(v2.secret(&id, "nope").is_err());
    let v3 = Vault::open_with_key(&e.dir, &key, &e.local).unwrap();
    assert_eq!(v3.items().len(), 1);
    assert_eq!(v3.audit().len(), 1);
}

#[test]
fn delete_and_overwrite() {
    let e = env();
    let (mut v, _) = create(&e);
    let id = ItemId::new();
    v.put(item_with(id, "a"), secrets("1")).unwrap();
    v.put(item_with(id, "b"), secrets("2")).unwrap();
    assert_eq!(v.get(&id).unwrap().name, "b");
    assert_eq!(v.secret(&id, "token").unwrap().expose(), "2");
    v.delete(&id).unwrap();
    assert!(v.get(&id).is_none());
    assert!(v.delete(&id).is_err());
    let a = v.audit();
    assert_eq!(a.len(), 3);
    assert_eq!(a[2].action, AuditAction::Delete);
}

#[test]
fn wrong_password_and_secret_key_rejected() {
    let e = env();
    let (_v, sk) = create(&e);
    assert!(Vault::open(&e.dir, "bad", &sk, &e.local).is_err());
    assert!(Vault::open(&e.dir, "pw", &SecretKey::generate(), &e.local).is_err());
    assert!(Vault::open(&e.dir, "pw", &sk, &e.local).is_ok());
}

#[test]
fn tampered_op_rejected() {
    let e = env();
    let (mut v, sk) = create(&e);
    v.put(item_with(ItemId::new(), "x"), secrets("s")).unwrap();
    let f = op_files(&e.dir).remove(0);
    let mut raw = fs::read(&f).unwrap();
    let pos = String::from_utf8_lossy(&raw).find("\"ct\":\"").unwrap() + 8;
    raw[pos] = if raw[pos] == b'0' { b'1' } else { b'0' }; // another valid hex digit
    fs::write(&f, &raw).unwrap();
    let err = Vault::open(&e.dir, "pw", &sk, &e.local).unwrap_err();
    assert!(err.to_string().contains("signature"), "{err}");
}

#[test]
fn truncated_last_op_of_own_device_is_quarantined() {
    let e = env();
    let (mut v, sk) = create(&e);
    v.put(item_with(ItemId::new(), "a"), secrets("s")).unwrap();
    // A crash left a half-written op 2 that the local state never recorded.
    let f1 = op_files(&e.dir).remove(0);
    let f2 = f1.with_file_name("2.op");
    fs::write(&f2, b"").unwrap();
    let files = [f1, f2];
    let mut v = Vault::open(&e.dir, "pw", &sk, &e.local).unwrap();
    assert_eq!(v.items().len(), 1);
    assert!(!files[1].exists());
    v.put(item_with(ItemId::new(), "c"), secrets("s")).unwrap();
    assert_eq!(
        Vault::open(&e.dir, "pw", &sk, &e.local)
            .unwrap()
            .items()
            .len(),
        2
    );
    // A truncated op that has a successor is still an error.
    let files: Vec<_> = op_files(&e.dir)
        .into_iter()
        .filter(|f| f.extension().is_some_and(|x| x == "op"))
        .collect();
    fs::write(&files[0], &fs::read(&files[0]).unwrap()[..20]).unwrap();
    assert!(Vault::open(&e.dir, "pw", &sk, &e.local).is_err());
}

#[test]
fn dropped_op_detected() {
    let e = env();
    let (mut v, sk) = create(&e);
    for n in ["a", "b", "c"] {
        v.put(item_with(ItemId::new(), n), secrets("s")).unwrap();
    }
    let files = op_files(&e.dir);
    let saved = fs::read(&files[1]).unwrap();
    fs::remove_file(&files[1]).unwrap();
    let err = Vault::open(&e.dir, "pw", &sk, &e.local).unwrap_err();
    assert!(err.to_string().contains("missing op 2"), "{err}");
    fs::write(&files[1], saved).unwrap();
    fs::remove_file(&files[2]).unwrap();
    let err = Vault::open(&e.dir, "pw", &sk, &e.local).unwrap_err();
    assert!(err.to_string().contains("rollback"), "{err}");
}

#[test]
fn join_second_device_and_merge() {
    let e = env();
    let (mut a, sk) = create(&e);
    let b_local = e._t.path().join("local-b");
    let mut b = Vault::join(&e.dir, "pw", &sk, "phone", &b_local).unwrap();
    assert_eq!(b.devices().len(), 2);
    let id = ItemId::new();
    a.put(item_with(id, "one"), secrets("1")).unwrap();
    b.reload().unwrap();
    assert_eq!(b.secret(&id, "token").unwrap().expose(), "1");
    b.put(item_with(id, "two"), secrets("2")).unwrap();
    a.reload().unwrap();
    assert_eq!(a.get(&id).unwrap().name, "two");
    let names: BTreeSet<_> = a.audit().iter().map(|r| r.device_name.clone()).collect();
    assert_eq!(names.len(), 2);
    assert!(Vault::join(&e.dir, "bad", &sk, "x", &e._t.path().join("l3")).is_err());
}

type Snap = Vec<(Item, BTreeMap<String, String>)>;

fn snapshot(v: &Vault) -> Snap {
    v.items()
        .into_iter()
        .map(|i| {
            let s = v
                .secret_names(&i.id)
                .into_iter()
                .map(|n| {
                    let val = v.secret(&i.id, &n).unwrap().expose().to_owned();
                    (n, val)
                })
                .collect();
            (i.clone(), s)
        })
        .collect()
}

fn copy_ops(from: &Path, to: &Path, seed: u64) {
    let mut files = op_files(from);
    files.sort_by_key(|f| {
        let mut h = blake3::Hasher::new();
        h.update(&seed.to_be_bytes());
        h.update(f.to_string_lossy().as_bytes());
        *h.finalize().as_bytes()
    });
    for f in files {
        let rel = f.strip_prefix(from).unwrap();
        let dst = to.join(rel);
        fs::create_dir_all(dst.parent().unwrap()).unwrap();
        fs::copy(&f, dst).unwrap();
    }
}

fn copy_all(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    fs::copy(from.join("header.json"), to.join("header.json")).unwrap();
    copy_ops(from, to, 0);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]
    #[test]
    fn replicas_converge(
        ops in proptest::collection::vec((0u8..2, 0usize..4, any::<bool>(), 0u8..8), 0..24),
        seeds in (any::<u64>(), any::<u64>(), any::<u64>()),
    ) {
        let e = env();
        let root = e._t.path().to_owned();
        let (a0, sk) = create(&e);
        let key = a0.export_vault_key();
        drop(a0);
        Vault::join(&e.dir, "pw", &sk, "b", &root.join("lb")).unwrap();
        Vault::join(&e.dir, "pw", &sk, "r", &root.join("lr")).unwrap();
        let (db, dr) = (root.join("vb"), root.join("vr"));
        copy_all(&e.dir, &db);
        copy_all(&e.dir, &dr);
        let mut va = Vault::open_with_key(&e.dir, &key, &e.local).unwrap();
        let mut vb = Vault::open_with_key(&db, &key, &root.join("lb")).unwrap();
        let mut vr = Vault::open_with_key(&dr, &key, &root.join("lr")).unwrap();
        let ids: Vec<ItemId> = (0..4).map(|_| ItemId::new()).collect();
        for (rep, idx, del, val) in ops {
            let v = if rep == 0 { &mut va } else { &mut vb };
            if del {
                if v.get(&ids[idx]).is_some() {
                    v.delete(&ids[idx]).unwrap();
                }
            } else {
                v.put(item_with(ids[idx], &format!("n{val}")), secrets(&val.to_string())).unwrap();
            }
        }
        copy_ops(&db, &e.dir, seeds.0);
        copy_ops(&e.dir, &db, seeds.1);
        copy_ops(&e.dir, &dr, seeds.2);
        copy_ops(&db, &dr, seeds.2 ^ 1);
        va.reload().unwrap();
        vb.reload().unwrap();
        vr.reload().unwrap();
        prop_assert_eq!(snapshot(&va), snapshot(&vb));
        prop_assert_eq!(snapshot(&va), snapshot(&vr));
        prop_assert_eq!(va.audit(), vr.audit());
    }
}

// ---------- review fixes ----------

#[test]
fn second_writer_of_one_device_cannot_replace_an_op() {
    let e = env();
    let (mut a, sk) = create(&e);
    let mut b = Vault::open(&e.dir, "pw", &sk, &e.local).unwrap();
    let (ia, ib) = (ItemId::new(), ItemId::new());
    a.put(item_with(ia, "first"), secrets("1")).unwrap();
    let err = b.put(item_with(ib, "second"), secrets("2")).unwrap_err();
    assert!(err.to_string().contains("exists already"), "{err}");
    let c = Vault::open(&e.dir, "pw", &sk, &e.local).unwrap();
    assert_eq!(c.secret(&ia, "token").unwrap().expose(), "1");
    assert!(c.get(&ib).is_none());
    // After a reload the second writer continues the chain.
    b.reload().unwrap();
    b.put(item_with(ib, "second"), secrets("2")).unwrap();
    assert_eq!(op_files(&e.dir).len(), 2);
}

#[test]
fn publish_new_never_replaces() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("1.op");
    crate::fsutil::publish_new(&p, b"one", false).unwrap();
    let err = crate::fsutil::publish_new(&p, b"two", false).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&p).unwrap(), b"one");
    assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1, "temp file left");
}

#[test]
fn offline_join_on_two_devices_keeps_both_and_stray_dirs_are_skipped() {
    let e = env();
    let (mut a, sk) = create(&e);
    let header = e.dir.join("header.json");
    let h0 = fs::read(&header).unwrap();
    let mut b = Vault::join(&e.dir, "pw", &sk, "phone", &e._t.path().join("local-b")).unwrap();
    // Device c joins offline from the old header: the registry entry of b is lost.
    fs::write(&header, &h0).unwrap();
    let mut c = Vault::join(&e.dir, "pw", &sk, "tablet", &e._t.path().join("local-c")).unwrap();
    assert!(c.devices().iter().all(|d| d.name != "phone"));
    let (ib, ic) = (ItemId::new(), ItemId::new());
    // b writes: its reload repairs the registry (union by device id).
    b.put(item_with(ib, "from-b"), secrets("b")).unwrap();
    c.put(item_with(ic, "from-c"), secrets("c")).unwrap();
    c.reload().unwrap();
    a.reload().unwrap();
    assert_eq!(a.devices().len(), 3);
    assert_eq!(a.secret(&ib, "token").unwrap().expose(), "b");
    assert_eq!(a.secret(&ic, "token").unwrap().expose(), "c");
    // A stray directory and ops of an unregistered device do not break the load.
    fs::create_dir_all(e.dir.join("ops").join("not-a-uuid")).unwrap();
    fs::create_dir_all(e.dir.join("ops").join(DeviceId::new().to_string())).unwrap();
    a.reload().unwrap();
    assert_eq!(a.items().len(), 2);
}

#[test]
fn device_that_lost_its_entry_repairs_it_on_open() {
    let e = env();
    let (_a, sk) = create(&e);
    let header = e.dir.join("header.json");
    let h0 = fs::read(&header).unwrap();
    let b_local = e._t.path().join("local-b");
    let _b = Vault::join(&e.dir, "pw", &sk, "phone", &b_local).unwrap();
    fs::write(&header, &h0).unwrap(); // sync conflict: the join of b is lost
    let b = Vault::open(&e.dir, "pw", &sk, &b_local).unwrap();
    assert!(b.devices().iter().any(|d| d.name == "phone"));
}

#[test]
fn version_1_header_is_read_and_migrated_on_unlock() {
    let e = env();
    let (v, sk) = create(&e);
    let mut h = read_header(&e.dir).unwrap();
    assert_eq!(h.version, 2);
    let kek = derive_kek(b"pw", &sk, &h.salt.0, &h.kdf).unwrap();
    h.version = 1;
    let (n, c) = seal(&kek, &wrap_aad(&h), &*v.export_vault_key()).unwrap();
    h.wrapped_key = Sealed {
        nonce: Hex(n.to_vec()),
        ct: Hex(c),
    };
    write_header(&e.dir, &h).unwrap();
    assert_eq!(read_header(&e.dir).unwrap().version, 1);
    Vault::open(&e.dir, "pw", &sk, &e.local).unwrap();
    assert_eq!(read_header(&e.dir).unwrap().version, 2);
    Vault::open(&e.dir, "pw", &sk, &e.local).unwrap();
}

#[test]
fn header_kdf_parameters_are_bound_and_capped() {
    let e = env();
    let (_v, sk) = create(&e);
    let mut h = read_header(&e.dir).unwrap();
    // A tampered kdf cost cannot unwrap the key.
    let mut t = h.clone();
    t.kdf.t += 1;
    assert!(unlock(&t, "pw", &sk).is_err());
    // The v2 AAD differs from the v1 AAD and covers salt and kdf.
    let mut s = h.clone();
    s.salt.0[0] ^= 1;
    assert_ne!(wrap_aad(&h), wrap_aad(&s));
    // A header that asks for more than 1 GiB is refused before Argon2 runs.
    h.kdf.m_kib = 2 * 1024 * 1024;
    write_header(&e.dir, &h).unwrap();
    let err = Vault::open(&e.dir, "pw", &sk, &e.local).unwrap_err();
    assert!(err.to_string().contains("out of range"), "{err}");
}

#[test]
fn second_create_does_not_overwrite_device_key() {
    let e = env();
    let (_v, _sk) = create(&e);
    let before = fs::read(e.local.join("device.json")).unwrap();
    let dir2 = e._t.path().join("vault2");
    let r = Vault::create_with_params(&dir2, "pw", None, "other", &e.local, fast());
    assert!(r.is_err());
    assert_eq!(fs::read(e.local.join("device.json")).unwrap(), before);
}

#[test]
fn lamport_and_seq_overflow_are_errors() {
    let e = env();
    let (mut v, _sk) = create(&e);
    v.loaded.max_lamport = u64::MAX;
    assert!(v.put(item_with(ItemId::new(), "a"), secrets("s")).is_err());
    v.loaded.max_lamport = 0;
    v.loaded.chains.insert(v.device_id, (u64::MAX, ZERO));
    assert!(v.put(item_with(ItemId::new(), "a"), secrets("s")).is_err());
}

#[test]
fn op_with_max_lamport_is_rejected_on_load() {
    let e = env();
    let (v, sk) = create(&e);
    let item_id = ItemId::new();
    let body = OpBody {
        lamport: u64::MAX,
        at: Utc::now(),
        item: Some(item_with(item_id, "a")),
        secrets: secrets("s"),
    };
    let pt = serde_json::to_vec(&body).unwrap();
    let aad = op_aad(&v.header.vault_id, &item_id, &v.device_id, 1, &ZERO);
    let (nonce, ct) = seal(&v.vault_key, &aad, &pt).unwrap();
    let hash = op_hash(&aad, &nonce, &ct);
    let sig = v.signing.sign(&hash);
    let env_op = Envelope {
        v: OP_VERSION,
        device: v.device_id,
        seq: 1,
        item: item_id,
        prev: Hex(ZERO.to_vec()),
        nonce: Hex(nonce.to_vec()),
        ct: Hex(ct),
        sig: Hex(sig.to_bytes().to_vec()),
    };
    let path = e.dir.join("ops").join(v.device_id.to_string());
    fs::create_dir_all(&path).unwrap();
    fs::write(path.join("1.op"), serde_json::to_vec(&env_op).unwrap()).unwrap();
    let err = Vault::open(&e.dir, "pw", &sk, &e.local).unwrap_err();
    assert!(err.to_string().contains("lamport"), "{err}");
}

#[test]
fn seen_entries_are_never_lowered() {
    let e = env();
    let (mut v, _sk) = create(&e);
    v.put(item_with(ItemId::new(), "a"), secrets("s")).unwrap();
    v.put(item_with(ItemId::new(), "b"), secrets("s")).unwrap();
    let id = v.device_id.to_string();
    assert_eq!(read_seen(&e.local).unwrap().devices[&id].seq, 2);
    // A stale writer holds an older view and must not lower the entry.
    let stale = Seen {
        devices: BTreeMap::from([(
            id.clone(),
            SeenEntry {
                seq: 1,
                hash: Hex(vec![0; 32]),
            },
        )]),
    };
    merge_seen(&e.local, &stale).unwrap();
    assert_eq!(read_seen(&e.local).unwrap().devices[&id].seq, 2);
}

#[test]
fn non_empty_corrupt_own_last_op_is_an_error() {
    let e = env();
    let (mut v, sk) = create(&e);
    v.put(item_with(ItemId::new(), "a"), secrets("s")).unwrap();
    let f1 = op_files(&e.dir).remove(0);
    let raw = fs::read(&f1).unwrap();
    fs::write(&f1, &raw[..raw.len() / 2]).unwrap();
    assert!(Vault::open(&e.dir, "pw", &sk, &e.local).is_err());
    assert!(f1.exists());
}

#[test]
fn enroll_rejects_same_id_with_other_key() {
    let e = env();
    let (mut v, _sk) = create(&e);
    let id = DeviceId::new();
    let k1 = SigningKey::from_bytes(&[1u8; 32]);
    let k2 = SigningKey::from_bytes(&[2u8; 32]);
    v.add_device(id, "p", k1.verifying_key().as_bytes())
        .unwrap();
    assert!(
        v.add_device(id, "p", k2.verifying_key().as_bytes())
            .is_err()
    );
    let d = v.devices().iter().find(|d| d.id == id).unwrap();
    assert_eq!(d.public_key, hex_enc(k1.verifying_key().as_bytes()));
}

#[test]
fn failed_join_removes_device_file() {
    let e = env();
    let (_v, sk) = create(&e);
    let b_local = e._t.path().join("local-b");
    // A directory in place of the lock file makes `enroll` fail.
    fs::create_dir_all(b_local.join(LOCK_FILE)).unwrap();
    assert!(Vault::join(&e.dir, "pw", &sk, "phone", &b_local).is_err());
    assert!(!b_local.join("device.json").exists());
}

#[test]
fn header_kdf_caps_are_tight() {
    let e = env();
    let (_v, _sk) = create(&e);
    let h = read_header(&e.dir).unwrap();
    for (m, t, p) in [(512 * 1024, 1, 1), (8, 17, 1), (8, 1, 17)] {
        let mut x = h.clone();
        x.kdf = KdfParams::new(m, t, p);
        write_header(&e.dir, &x).unwrap();
        let err = read_header(&e.dir).unwrap_err();
        assert!(err.to_string().contains("out of range"), "{err}");
    }
}
