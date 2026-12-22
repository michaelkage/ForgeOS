use criterion::{black_box, criterion_group, criterion_main, Criterion};
use forgeos_core::{BuildId, BuildSnapshot, DeviceId, Sha256Digest, SourcePin};

fn benchmark_sha256(c: &mut Criterion) {
    let payload = vec![0xA5; 1024 * 1024];
    c.bench_function("sha256/1_mib", |b| {
        b.iter(|| Sha256Digest::hash(black_box(&payload)))
    });
}

fn benchmark_snapshot_validation(c: &mut Criterion) {
    let snapshot = BuildSnapshot {
        schema_version: 1,
        build_id: BuildId::new(),
        device_id: DeviceId::new(),
        manifest_digest: Sha256Digest::hash(b"benchmark manifest"),
        sources: (0..200)
            .map(|index| SourcePin {
                path: format!("vendor/source-{index:03}"),
                repository: format!("https://github.com/example/source-{index}.git"),
                commit: "0123456789abcdef0123456789abcdef01234567".into(),
            })
            .collect(),
    };
    c.bench_function("snapshot/validate_200_sources", |b| {
        b.iter(|| black_box(&snapshot).validate().unwrap())
    });
}

criterion_group!(domain_benches, benchmark_sha256, benchmark_snapshot_validation);
criterion_main!(domain_benches);
