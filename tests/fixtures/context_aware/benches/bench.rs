use criterion::{black_box, criterion_group, criterion_main, Criterion};
use rand::Rng;

fn bench_thread_rng(c: &mut Criterion) {
    c.bench_function("thread_rng", |b| {
        b.iter(|| black_box(rand::thread_rng().r#gen::<u64>()))
    });
}

criterion_group!(benches, bench_thread_rng);
criterion_main!(benches);
