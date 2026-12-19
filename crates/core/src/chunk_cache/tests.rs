use super::*;

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
        h.append(
            http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            v.parse().unwrap(),
        );
    }
    h
}

fn r(start: u64, end: u64) -> ByteRange {
    ByteRange { start, end }
}

#[test]
fn parses_single_byte_ranges() {
    assert_eq!(
        RangeRequest::parse("bytes=0-1023"),
        Some(RangeRequest::Bounded {
            start: 0,
            end: 1023
        })
    );
    assert_eq!(
        RangeRequest::parse("bytes=100-"),
        Some(RangeRequest::From { start: 100 })
    );
    assert_eq!(
        RangeRequest::parse("bytes=-8"),
        Some(RangeRequest::Suffix { len: 8 })
    );
    assert_eq!(
        RangeRequest::parse(" bytes= 5 - 9 "),
        Some(RangeRequest::Bounded { start: 5, end: 9 })
    );
}

#[test]
fn rejects_ranges_left_to_the_backend() {
    for value in [
        "bytes=0-1,4-5",
        "items=0-1",
        "bytes=9-5",
        "bytes=-0",
        "bytes=-",
        "bytes=a-b",
        "bytes=+1-2",
        "0-10",
    ] {
        assert_eq!(RangeRequest::parse(value), None, "{value}");
    }
}

#[test]
fn resolves_against_object_size() {
    let size = 1000;
    assert_eq!(
        RangeRequest::Bounded {
            start: 10,
            end: 5000
        }
        .resolve(size),
        Some(r(10, 999))
    );
    assert_eq!(
        RangeRequest::From { start: 990 }.resolve(size),
        Some(r(990, 999))
    );
    assert_eq!(
        RangeRequest::Suffix { len: 8 }.resolve(size),
        Some(r(992, 999))
    );
    // A suffix longer than the object is the whole object.
    assert_eq!(
        RangeRequest::Suffix { len: 5000 }.resolve(size),
        Some(r(0, 999))
    );
    // Unsatisfiable: left to the backend's 416.
    assert_eq!(
        RangeRequest::Bounded {
            start: 1000,
            end: 2000
        }
        .resolve(size),
        None
    );
    assert_eq!(RangeRequest::From { start: 1000 }.resolve(size), None);
    assert_eq!(RangeRequest::Suffix { len: 1 }.resolve(0), None);
}

#[test]
fn only_bounded_ranges_have_an_upper_bound() {
    assert_eq!(
        RangeRequest::Bounded { start: 1, end: 2 }.bounded(),
        Some(r(1, 2))
    );
    assert_eq!(RangeRequest::From { start: 1 }.bounded(), None);
    assert_eq!(RangeRequest::Suffix { len: 1 }.bounded(), None);
}

#[test]
fn cacheable_range_requires_a_plain_single_range() {
    assert_eq!(
        cacheable_range(&headers(&[("range", "bytes=0-9")])),
        Some(RangeRequest::Bounded { start: 0, end: 9 })
    );
    // Full-object reads are never chunk-cached.
    assert_eq!(cacheable_range(&headers(&[])), None);
    for conditional in [
        "if-match",
        "if-none-match",
        "if-modified-since",
        "if-unmodified-since",
        "if-range",
    ] {
        assert_eq!(
            cacheable_range(&headers(&[("range", "bytes=0-9"), (conditional, "x")])),
            None,
            "{conditional}"
        );
    }
    assert_eq!(
        cacheable_range(&headers(&[
            ("range", "bytes=0-9"),
            ("range", "bytes=20-29")
        ])),
        None
    );
}

#[test]
fn chunk_math_aligns_to_chunk_size() {
    let config = ChunkCacheConfig {
        chunk_size: 100,
        ..Default::default()
    };
    assert_eq!(config.chunk_span(r(0, 0)), (0, 0));
    assert_eq!(config.chunk_span(r(99, 100)), (0, 1));
    assert_eq!(config.chunk_span(r(250, 450)), (2, 4));
    assert_eq!(config.span_range(2, 4, None), r(200, 499));
    // The last chunk is clipped to the object.
    assert_eq!(config.span_range(2, 4, Some(420)), r(200, 419));
}

#[test]
fn small_reads_stay_small() {
    let config = ChunkCacheConfig::default();
    // A Parquet footer read touches one chunk.
    let footer = RangeRequest::Suffix { len: 8 }.resolve(5 << 30).unwrap();
    let (first, last) = config.chunk_span(footer);
    assert_eq!(first, last);
    assert!(config.within_limit(footer));
    // A bulk read streams uncached.
    assert!(!config.within_limit(r(0, config.max_range)));
    assert!(config.within_limit(r(0, config.max_range - 1)));
}

#[test]
fn chunk_keys_carry_content_identity_etag_and_chunk_size() {
    let config = ChunkCacheConfig::default();
    let key = content_key("acct:prod", "dir/file name?.parquet");
    let chunk = config.chunk_key(&key, "\"abc\"", 3);
    assert_eq!(
        chunk,
        "https://chunk-cache.multistore.internal/v1/acct%3Aprod%2Fdir%2Ffile%20name%3F.parquet/%22abc%22/1048576/3"
    );
    // A new version or a new chunk size never reads old entries.
    assert_ne!(chunk, config.chunk_key(&key, "\"def\"", 3));
    let smaller = ChunkCacheConfig {
        chunk_size: 4096,
        ..Default::default()
    };
    assert_ne!(chunk, smaller.chunk_key(&key, "\"abc\"", 3));
    // Keys that differ only in where "/" falls stay distinct.
    assert_ne!(
        config.manifest_key(&content_key("a", "b/c")),
        config.manifest_key(&content_key("a/b", "c"))
    );
}

#[test]
fn manifest_from_partial_response() {
    let h = headers(&[
        ("content-range", "bytes 0-1048575/5000000"),
        ("content-length", "1048576"),
        ("etag", "\"abc\""),
        ("content-type", "application/vnd.apache.parquet"),
        ("last-modified", "Wed, 01 Jan 2025 00:00:00 GMT"),
        ("x-amz-meta-owner", "someone"),
        ("x-amz-request-id", "REQ"),
        ("date", "Wed, 01 Jan 2025 00:00:00 GMT"),
    ]);
    let (manifest, range) = ObjectManifest::from_partial_response(206, &h).unwrap();
    assert_eq!(range, r(0, 1_048_575));
    assert_eq!(manifest.size, 5_000_000);
    assert_eq!(manifest.etag, "\"abc\"");
    assert!(!manifest.encoded);
    let names: Vec<&str> = manifest.headers.iter().map(|(n, _)| n.as_str()).collect();
    assert!(names.contains(&"content-type"));
    assert!(names.contains(&"last-modified"));
    assert!(names.contains(&"x-amz-meta-owner"));
    assert!(names.contains(&"etag"));
    for per_response in [
        "content-range",
        "content-length",
        "x-amz-request-id",
        "date",
    ] {
        assert!(!names.contains(&per_response), "{per_response}");
    }
}

#[test]
fn manifest_needs_a_206_a_total_size_and_a_strong_etag() {
    let ok = [("content-range", "bytes 0-9/100"), ("etag", "\"e\"")];
    assert!(ObjectManifest::from_partial_response(206, &headers(&ok)).is_some());
    assert!(ObjectManifest::from_partial_response(200, &headers(&ok)).is_none());
    assert!(ObjectManifest::from_partial_response(
        206,
        &headers(&[("content-range", "bytes 0-9/*"), ("etag", "\"e\"")])
    )
    .is_none());
    assert!(ObjectManifest::from_partial_response(
        206,
        &headers(&[("content-range", "bytes 0-9/100"), ("etag", "W/\"e\"")])
    )
    .is_none());
    assert!(ObjectManifest::from_partial_response(
        206,
        &headers(&[("content-range", "bytes 0-9/100")])
    )
    .is_none());
}

#[test]
fn encoded_objects_are_flagged() {
    let (manifest, _) = ObjectManifest::from_partial_response(
        206,
        &headers(&[
            ("content-range", "bytes 0-9/100"),
            ("etag", "\"e\""),
            ("content-encoding", "br"),
        ]),
    )
    .unwrap();
    assert!(manifest.encoded);
    let (manifest, _) = ObjectManifest::from_partial_response(
        206,
        &headers(&[
            ("content-range", "bytes 0-9/100"),
            ("etag", "\"e\""),
            ("content-encoding", "identity"),
        ]),
    )
    .unwrap();
    assert!(!manifest.encoded);
}

#[test]
fn cached_response_headers_describe_the_client_range() {
    let manifest = ObjectManifest {
        size: 5000,
        etag: "\"e\"".into(),
        encoded: false,
        headers: vec![
            ("content-type".into(), "image/tiff".into()),
            ("etag".into(), "\"e\"".into()),
        ],
    };
    let h = manifest.response_headers(r(100, 199), CacheStatus::Hit);
    assert_eq!(h["content-range"], "bytes 100-199/5000");
    assert_eq!(h["content-length"], "100");
    assert_eq!(h["accept-ranges"], "bytes");
    assert_eq!(h["content-type"], "image/tiff");
    assert_eq!(h["etag"], "\"e\"");
    assert_eq!(h[CACHE_STATUS_HEADER], "HIT");
}

#[test]
fn content_range_parsing() {
    assert_eq!(parse_content_range("bytes 0-9/100"), Some((r(0, 9), 100)));
    assert_eq!(parse_content_range("bytes 0-9/*"), None);
    assert_eq!(parse_content_range("bytes 0-100/100"), None);
    assert_eq!(parse_content_range("bytes */100"), None);
}

#[test]
fn missing_chunks_are_grouped_into_runs() {
    assert_eq!(missing_runs(5, &[true, true]), vec![]);
    assert_eq!(missing_runs(5, &[false, false, false]), vec![(5, 7)]);
    assert_eq!(
        missing_runs(5, &[false, true, false, false, true, false]),
        vec![(5, 5), (7, 8), (10, 10)]
    );
}

#[test]
fn intersect_clips_ranges() {
    assert_eq!(r(0, 99).intersect(r(50, 149)), Some(r(50, 99)));
    assert_eq!(r(0, 99).intersect(r(100, 149)), None);
}
